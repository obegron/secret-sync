package main

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
)

func TestProcessNextSecretItemRetriesOnlyRetryableErrors(t *testing.T) {
	tests := []struct {
		name        string
		err         error
		wantRequeue int
	}{
		{name: "temporary", err: errors.New("temporary failure"), wantRequeue: 1},
		{name: "permanent", err: permanentError{errors.New("bad annotation")}, wantRequeue: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret := sourceSecret(`[{"kind":"cluster","namespace":"a"}]`)
			indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
			if err := indexer.Add(secret); err != nil {
				t.Fatalf("indexer.Add() error = %v", err)
			}
			queue := workqueue.NewTypedRateLimitingQueue(
				workqueue.NewTypedItemExponentialFailureRateLimiter[string](time.Millisecond, time.Second),
			)
			defer queue.ShutDown()
			key := sourceKey(secret)
			queue.Add(key)

			ctrl := &controller{}
			s := ctrl.pushSync()
			s.reconcile = func(context.Context, *corev1.Secret) error { return tt.err }
			if ok := ctrl.processNextSecretItem(context.Background(), queue, indexer, newSourceTracker(), s); !ok {
				t.Fatal("processNextSecretItem() stopped worker unexpectedly")
			}

			if got := queue.NumRequeues(key); got != tt.wantRequeue {
				t.Fatalf("queue.NumRequeues() = %d, want %d", got, tt.wantRequeue)
			}
			if got := ctrl.metrics.reconcileErrors.Load(); got != 1 {
				t.Fatalf("reconcileErrors = %d, want 1", got)
			}
			if got, _ := ctrl.metrics.lastErrorCategory.Load().(string); got != "push_reconcile_failed" {
				t.Fatalf("lastErrorCategory = %q, want push_reconcile_failed", got)
			}
		})
	}
}

func TestDeletedSecretHandlesTombstone(t *testing.T) {
	want := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "source-ns", Name: "source-secret"}}
	got := deletedSecret(cache.DeletedFinalStateUnknown{Key: "source-ns/source-secret", Obj: want})
	if got != want {
		t.Fatalf("deletedSecret() = %p, want %p", got, want)
	}
	if got := deletedSecret("unexpected"); got != nil {
		t.Fatalf("deletedSecret() = %#v, want nil", got)
	}
}

func TestSyncSourcePrunesDroppedTargets(t *testing.T) {
	const both = `[{"kind":"cluster","namespace":"a"},{"kind":"cluster","namespace":"b"}]`
	tests := []struct {
		name   string
		change func(*corev1.Secret)
		wantA  bool
		wantB  bool
	}{
		{
			name:   "target dropped",
			change: func(s *corev1.Secret) { s.Annotations[annSyncTargets] = `[{"kind":"cluster","namespace":"a"}]` },
			wantA:  true,
		},
		{
			name: "same target named explicitly",
			change: func(s *corev1.Secret) {
				s.Annotations[annSyncTargets] = `[{"kind":"cluster","namespace":"a","name":"source-secret"},{"kind":"cluster","namespace":"b"}]`
			},
			wantA: true, wantB: true,
		},
		{
			name: "target dropped with retain policy",
			change: func(s *corev1.Secret) {
				s.Annotations[annSyncTargets] = `[{"kind":"cluster","namespace":"a"}]`
				s.Annotations[annDeletePolicy] = "retain"
			},
			wantA: true, wantB: true,
		},
		{
			name:   "invalid annotation keeps copies",
			change: func(s *corev1.Secret) { s.Annotations[annSyncTargets] = `[{` },
			wantA:  true, wantB: true,
		},
		{
			name:   "label removed",
			change: func(s *corev1.Secret) { delete(s.Labels, labelSyncEnabled) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			client := fake.NewSimpleClientset()
			ctrl := pushController(client, client)
			tracker := newSourceTracker()
			src := sourceSecret(both)
			if err := ctrl.syncSource(ctx, ctrl.pushSync(), tracker, sourceKey(src), src); err != nil {
				t.Fatalf("initial syncSource() error = %v", err)
			}

			changed := src.DeepCopy()
			tt.change(changed)
			_ = ctrl.syncSource(ctx, ctrl.pushSync(), tracker, sourceKey(src), changed)

			if got := secretExists(t, client, "a", src.Name); got != tt.wantA {
				t.Errorf("copy in a exists = %v, want %v", got, tt.wantA)
			}
			if got := secretExists(t, client, "b", src.Name); got != tt.wantB {
				t.Errorf("copy in b exists = %v, want %v", got, tt.wantB)
			}
		})
	}
}

func TestSyncSourceDeleteLeavesUnownedTargetAlone(t *testing.T) {
	ctx := context.Background()
	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "source-secret"},
	})
	ctrl := pushController(client, client)
	tracker := newSourceTracker()
	src := sourceSecret(`[{"kind":"cluster","namespace":"a"}]`)
	tracker.observe(src, resolvePushTargets)

	// Must succeed: an error here would be retried forever.
	if err := ctrl.syncSource(ctx, ctrl.pushSync(), tracker, sourceKey(src), nil); err != nil {
		t.Fatalf("syncSource() error = %v", err)
	}
	if !secretExists(t, client, "a", src.Name) {
		t.Fatal("unowned Secret was deleted")
	}
}

func TestRunPushFollowsSourceLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	local, host := fake.NewSimpleClientset(), fake.NewSimpleClientset()
	ctrl := pushController(host, local)
	done := make(chan struct{})
	go func() { defer close(done); ctrl.runPush(ctx) }()
	eventually(t, "ready", ctrl.ready.Load)

	src := sourceSecret(`[{"kind":"cluster","namespace":"a"}]`)
	secrets := local.CoreV1().Secrets(src.Namespace)
	if _, err := secrets.Create(ctx, src, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "copy in a", func() bool { return secretExists(t, host, "a", src.Name) })

	moved := src.DeepCopy()
	moved.Annotations[annSyncTargets] = `[{"kind":"cluster","namespace":"b"}]`
	if _, err := secrets.Update(ctx, moved, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "move from a to b", func() bool {
		return !secretExists(t, host, "a", src.Name) && secretExists(t, host, "b", src.Name)
	})

	if err := secrets.Delete(ctx, src.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "removal from b", func() bool { return !secretExists(t, host, "b", src.Name) })

	cancel()
	<-done
}

func pushController(host, local kubernetes.Interface) *controller {
	return &controller{
		hostClient:  host,
		localClient: local,
		cfg:         runtimeConfig{syncMode: modePush, defaultDeletePolicy: "delete"},
	}
}

func sourceSecret(targets string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "source-ns",
			Name:        "source-secret",
			Labels:      map[string]string{labelSyncEnabled: "true"},
			Annotations: map[string]string{annSyncTargets: targets},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{"key": []byte("value")},
	}
}

func secretExists(t *testing.T, client kubernetes.Interface, namespace, name string) bool {
	t.Helper()
	_, err := client.CoreV1().Secrets(namespace).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatalf("Get(%s/%s) error = %v", namespace, name, err)
	}
	return err == nil
}

func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
