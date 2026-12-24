package main

import (
	"context"
	"fmt"
	"log"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
)

// syncEnabledSelector keeps Secrets that did not opt in out of the cache.
const syncEnabledSelector = labelSyncEnabled + "=true"

const syncWorkers = 5

// Failed sources are retried at most this far apart, so that targets fill quickly
// once a missing namespace or a recreated cluster is available.
const (
	retryBaseDelay = 100 * time.Millisecond
	retryMaxDelay  = time.Minute
)

func (c *controller) runKubernetesSecretSync(ctx context.Context, client kubernetes.Interface, namespace string, s sourceSync) {
	factory := informers.NewSharedInformerFactoryWithOptions(
		client,
		c.cfg.resyncInterval,
		informers.WithNamespace(namespace),
		informers.WithTweakListOptions(func(options *metav1.ListOptions) {
			options.LabelSelector = syncEnabledSelector
		}),
	)
	secretInformer := factory.Core().V1().Secrets().Informer()
	// The queue holds only keys, so work for one Secret never runs in parallel
	// and a delete cannot race with a recreate.
	queue := workqueue.NewTypedRateLimitingQueueWithConfig(
		workqueue.NewTypedItemExponentialFailureRateLimiter[string](retryBaseDelay, retryMaxDelay),
		workqueue.TypedRateLimitingQueueConfig[string]{Name: s.mode + "-secrets"},
	)
	defer queue.ShutDown()

	tracker := newSourceTracker()
	enqueue := func(secret *corev1.Secret) {
		tracker.observe(secret, s.targets)
		queue.Add(sourceKey(secret))
	}
	if _, err := secretInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if secret, ok := obj.(*corev1.Secret); ok {
				enqueue(secret)
			}
		},
		UpdateFunc: func(_, newObj any) {
			if secret, ok := newObj.(*corev1.Secret); ok {
				enqueue(secret)
			}
		},
		DeleteFunc: func(obj any) {
			if secret := deletedSecret(obj); secret != nil {
				enqueue(secret)
			}
		},
	}); err != nil {
		log.Printf("%s register secret event handler: %v", s.mode, err)
		return
	}

	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), secretInformer.HasSynced) {
		if ctx.Err() == nil {
			log.Printf("%s secret cache sync failed", s.mode)
		}
		return
	}

	for range syncWorkers {
		go func() {
			for c.processNextSecretItem(ctx, queue, secretInformer.GetIndexer(), tracker, s) {
			}
		}()
	}
	c.ready.Store(true)
	c.watchCopies(ctx, s.targetClient, queue.Add)
	c.adoptInBackground(ctx, s.targetClient, tracker, queue.Add)

	<-ctx.Done()
}

func deletedSecret(obj any) *corev1.Secret {
	if secret, ok := obj.(*corev1.Secret); ok {
		return secret
	}
	tombstone, ok := obj.(cache.DeletedFinalStateUnknown)
	if !ok {
		return nil
	}
	secret, _ := tombstone.Obj.(*corev1.Secret)
	return secret
}

func (c *controller) processNextSecretItem(
	ctx context.Context,
	queue workqueue.TypedRateLimitingInterface[string],
	indexer cache.Indexer,
	tracker *sourceTracker,
	s sourceSync,
) bool {
	key, shutdown := queue.Get()
	if shutdown {
		return false
	}
	defer queue.Done(key)

	start := time.Now()
	current, err := indexedSecret(indexer, key)
	if err == nil {
		err = c.syncSource(ctx, s, tracker, key, current)
	}
	if err != nil {
		log.Printf("%s sync %s failed: %v", s.mode, key, err)
		if isPermanent(err) {
			queue.Forget(key)
		} else {
			queue.AddRateLimited(key)
		}
		return true
	}

	queue.Forget(key)
	c.recordSuccess(time.Since(start))
	return true
}

func indexedSecret(indexer cache.Indexer, key string) (*corev1.Secret, error) {
	obj, exists, err := indexer.GetByKey(key)
	if err != nil {
		return nil, fmt.Errorf("index lookup %s: %w", key, err)
	}
	if !exists {
		return nil, nil
	}
	secret, ok := obj.(*corev1.Secret)
	if !ok {
		return nil, permanentError{fmt.Errorf("unexpected index object type %T for %s", obj, key)}
	}
	return secret, nil
}
