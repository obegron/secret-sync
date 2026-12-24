package main

import (
	"context"
	"log"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// annDrifted exists only in the cache of watchCopies.
const annDrifted = "obegron.github.io/internal-drifted"

// watchCopies enqueues the source of every copy that is deleted or edited, for
// example because its namespace or the whole target cluster was recreated.
// Without this, such copies are only restored at the next resync.
func (c *controller) watchCopies(ctx context.Context, client kubernetes.Interface, enqueue func(string)) {
	if c.instanceID == "" {
		return
	}
	factory := informers.NewSharedInformerFactoryWithOptions(
		client,
		0,
		informers.WithTweakListOptions(func(options *metav1.ListOptions) {
			options.LabelSelector = labelInstance + "=" + c.instanceID
		}),
	)
	informer := factory.Core().V1().Secrets().Informer()
	if err := informer.SetTransform(slimCopy); err != nil {
		log.Printf("watch copies: %v", err)
		return
	}
	var warnForbidden sync.Once
	if err := informer.SetWatchErrorHandlerWithContext(func(ctx context.Context, r *cache.Reflector, err error) {
		if apierrors.IsForbidden(err) {
			warnForbidden.Do(func() {
				log.Printf("warning: not allowed to watch copies; changed copies are restored every %s only: %v", c.cfg.resyncInterval, err)
			})
			return
		}
		cache.DefaultWatchErrorHandler(ctx, r, err)
	}); err != nil {
		log.Printf("watch copies: %v", err)
		return
	}
	if _, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		UpdateFunc: func(_, obj any) {
			if secret, ok := obj.(*corev1.Secret); ok && secret.Annotations[annDrifted] != "" {
				enqueueSourceOf(secret, enqueue)
			}
		},
		DeleteFunc: func(obj any) {
			if secret := deletedSecret(obj); secret != nil {
				enqueueSourceOf(secret, enqueue)
			}
		},
	}); err != nil {
		log.Printf("watch copies: %v", err)
		return
	}
	factory.Start(ctx.Done())
}

func enqueueSourceOf(secret *corev1.Secret, enqueue func(string)) {
	if source := secret.Annotations[annSourceRef]; strings.Contains(source, "/") {
		enqueue(source)
	}
}

// slimCopy keeps secret data of copies out of the cache. It records whether the
// data still matches the checksum, which tells edits by others from our own.
func slimCopy(obj any) (any, error) {
	secret, ok := obj.(*corev1.Secret)
	if !ok {
		return obj, nil
	}
	slim := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Namespace:       secret.Namespace,
		Name:            secret.Name,
		UID:             secret.UID,
		ResourceVersion: secret.ResourceVersion,
		Annotations:     map[string]string{annSourceRef: secret.Annotations[annSourceRef]},
	}}
	if _, seen := secret.Annotations[annDrifted]; seen {
		slim.Annotations[annDrifted] = "true"
	} else if secret.Data != nil || secret.Type != "" {
		if checksum, err := secretChecksum(secret); err != nil || checksum != secret.Annotations[annChecksum] {
			slim.Annotations[annDrifted] = "true"
		}
	}
	return slim, nil
}
