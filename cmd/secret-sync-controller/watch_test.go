package main

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
)

func TestProcessNextSecretItemRetriesErrors(t *testing.T) {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "source-ns", Name: "source-secret"}}
	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	if err := indexer.Add(secret); err != nil {
		t.Fatalf("indexer.Add() error = %v", err)
	}

	queue := workqueue.NewTypedRateLimitingQueue(
		workqueue.NewTypedItemExponentialFailureRateLimiter[queueItem](time.Millisecond, time.Second),
	)
	defer queue.ShutDown()
	item := queueItem{action: queueActionReconcile, namespace: secret.Namespace, name: secret.Name}
	queue.Add(item)

	ctrl := &controller{}
	wantErr := errors.New("temporary failure")
	reconcile := func(context.Context, *corev1.Secret) error { return wantErr }
	if ok := ctrl.processNextSecretItem(context.Background(), queue, indexer, modePush, reconcile, nil); !ok {
		t.Fatal("processNextSecretItem() stopped worker unexpectedly")
	}

	if got := queue.NumRequeues(item); got != 1 {
		t.Fatalf("queue.NumRequeues() = %d, want 1", got)
	}
	if got := ctrl.metrics.reconcileErrors.Load(); got != 1 {
		t.Fatalf("reconcileErrors = %d, want 1", got)
	}
	if got, _ := ctrl.metrics.lastErrorCategory.Load().(string); got != "push_reconcile_failed" {
		t.Fatalf("lastErrorCategory = %q, want push_reconcile_failed", got)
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

func TestProcessNextSecretItemSkipsStaleDelete(t *testing.T) {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "source-ns", Name: "source-secret"}}
	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	if err := indexer.Add(secret); err != nil {
		t.Fatalf("indexer.Add() error = %v", err)
	}

	queue := workqueue.NewTypedRateLimitingQueue(
		workqueue.NewTypedItemExponentialFailureRateLimiter[queueItem](time.Millisecond, time.Second),
	)
	defer queue.ShutDown()
	item := queueItem{
		action:    queueActionDelete,
		namespace: secret.Namespace,
		name:      secret.Name,
		secret:    secret.DeepCopy(),
	}
	queue.Add(item)

	deleteCalls := 0
	handleDelete := func(context.Context, *corev1.Secret) error {
		deleteCalls++
		return nil
	}
	ctrl := &controller{}
	if ok := ctrl.processNextSecretItem(context.Background(), queue, indexer, modePush, nil, handleDelete); !ok {
		t.Fatal("processNextSecretItem() stopped worker unexpectedly")
	}
	if deleteCalls != 0 {
		t.Fatalf("delete handler calls = %d, want 0", deleteCalls)
	}
}
