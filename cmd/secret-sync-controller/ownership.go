package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"maps"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	serviceAccountTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	adoptRetryInterval      = 30 * time.Second
)

// resolveInstanceID returns the label value that marks copies made by this
// installation. It must differ between installations, also across clusters,
// because unmarked or foreign copies are never cleaned up at startup. Unless
// INSTANCE_ID is set, it is based on the UID of the pod's ServiceAccount. The
// source location is included so that pointing the controller at another cluster
// does not make every existing copy look orphaned.
func resolveInstanceID(cfg runtimeConfig, tokenFile string) (string, error) {
	identity := cfg.instanceID
	if identity == "" {
		uid, err := serviceAccountUID(tokenFile)
		if err != nil {
			return "", err
		}
		identity = uid
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{
		identity, cfg.syncMode, cfg.sourceProvider, cfg.hostKubeconfig, cfg.hostAPIServer, cfg.bridgeBaseURL,
	}, "\n")))
	return hex.EncodeToString(sum[:8]), nil
}

// serviceAccountUID reads the UID from the pod's own token. The signature is not
// checked: the value only names this installation and grants nothing.
func serviceAccountUID(tokenFile string) (string, error) {
	raw, err := os.ReadFile(tokenFile)
	if err != nil {
		return "", err
	}
	claims := struct {
		jwt.RegisteredClaims
		Kubernetes struct {
			ServiceAccount struct {
				UID string `json:"uid"`
			} `json:"serviceaccount"`
		} `json:"kubernetes.io"`
	}{}
	if _, _, err := jwt.NewParser().ParseUnverified(strings.TrimSpace(string(raw)), &claims); err != nil {
		return "", fmt.Errorf("parse service account token: %w", err)
	}
	if claims.Kubernetes.ServiceAccount.UID == "" {
		return "", fmt.Errorf("token %q has no service account UID", tokenFile)
	}
	return claims.Kubernetes.ServiceAccount.UID, nil
}

// managedMetadata returns the labels and annotations of a copy, keeping metadata
// that others added to it.
func (c *controller) managedMetadata(existing metav1.ObjectMeta, src *corev1.Secret, checksum string) (labels, annotations map[string]string) {
	labels = maps.Clone(existing.Labels)
	if c.instanceID != "" {
		if labels == nil {
			labels = make(map[string]string, 1)
		}
		labels[labelInstance] = c.instanceID
	}

	annotations = maps.Clone(existing.Annotations)
	if annotations == nil {
		annotations = make(map[string]string, 5)
	}
	annotations[annManagedBy] = controllerName
	annotations[annSourceRef] = sourceKey(src)
	annotations[annChecksum] = checksum
	annotations[annDeletePolicy] = c.deletePolicyFor(src)
	annotations[annTargetRef] = existing.Namespace + "/" + existing.Name
	return labels, annotations
}

// adoptCopies finds copies this installation made earlier and hands them to the
// tracker, so that those whose source or target entry disappeared while the
// controller was down are cleaned up like any other. It returns the source keys
// to sync. The caller must already have a complete view of the sources.
func (c *controller) adoptCopies(ctx context.Context, client kubernetes.Interface, tracker *sourceTracker) ([]string, error) {
	copies, err := client.CoreV1().Secrets(metav1.NamespaceAll).List(ctx, metav1.ListOptions{
		LabelSelector: labelInstance + "=" + c.instanceID,
	})
	if err != nil {
		return nil, fmt.Errorf("list existing copies: %w", err)
	}

	var keys []string
	for i := range copies.Items {
		existing := &copies.Items[i]
		namespace, name, ok := strings.Cut(existing.Annotations[annSourceRef], "/")
		if !ok || existing.Annotations[annManagedBy] != controllerName {
			continue
		}
		if existing.Annotations[annTargetRef] != existing.Namespace+"/"+existing.Name {
			continue // someone duplicated a copy together with its metadata
		}
		if c.cfg.sourceNamespace != "" && namespace != c.cfg.sourceNamespace {
			continue // outside the watched scope, so its source cannot be checked
		}
		policy := normalizeDeletePolicy(existing.Annotations[annDeletePolicy])
		if policy == "" {
			continue
		}
		source := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Namespace:   namespace,
			Name:        name,
			Annotations: map[string]string{annDeletePolicy: policy},
		}}
		tracker.adopt(source, syncTarget{Kind: targetKindCluster, Namespace: existing.Namespace, Name: existing.Name})
		keys = append(keys, sourceKey(source))
	}
	return keys, nil
}

// adoptCopiesOnce wraps adoptCopies with logging and reports whether the startup
// check is finished. Missing permission is final; other errors are worth a retry.
func (c *controller) adoptCopiesOnce(ctx context.Context, client kubernetes.Interface, tracker *sourceTracker) (keys []string, done bool) {
	if c.instanceID == "" {
		return nil, true
	}
	keys, err := c.adoptCopies(ctx, client, tracker)
	switch {
	case err == nil:
		return keys, true
	case apierrors.IsForbidden(err):
		log.Printf("warning: cannot check for copies orphaned while the controller was down: %v", err)
		return nil, true
	default:
		log.Printf("check for orphaned copies failed, will retry: %v", err)
		return nil, false
	}
}

// adoptInBackground runs the startup check until it is finished and enqueues the
// sources found.
func (c *controller) adoptInBackground(ctx context.Context, client kubernetes.Interface, tracker *sourceTracker, enqueue func(string)) {
	for {
		keys, done := c.adoptCopiesOnce(ctx, client, tracker)
		for _, key := range keys {
			enqueue(key)
		}
		if done {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(adoptRetryInterval):
		}
	}
}
