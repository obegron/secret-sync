package main

import (
	"context"
	"fmt"
	"log"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
)

type queueAction string

const (
	queueActionReconcile queueAction = "reconcile"
	queueActionDelete    queueAction = "delete"
)

type queueItem struct {
	action    queueAction
	namespace string
	name      string
	secret    *corev1.Secret
}

type secretHandler func(context.Context, *corev1.Secret) error

func (c *controller) runKubernetesSecretSync(
	ctx context.Context,
	client kubernetes.Interface,
	namespace string,
	queueName string,
	mode string,
	reconcile secretHandler,
	handleDelete secretHandler,
) {
	factory := informers.NewSharedInformerFactoryWithOptions(
		client,
		0,
		informers.WithNamespace(namespace),
	)
	secretInformer := factory.Core().V1().Secrets().Informer()
	queue := workqueue.NewTypedRateLimitingQueueWithConfig(
		workqueue.DefaultTypedControllerRateLimiter[queueItem](),
		workqueue.TypedRateLimitingQueueConfig[queueItem]{Name: queueName},
	)
	defer queue.ShutDown()

	_, _ = secretInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if secret, ok := obj.(*corev1.Secret); ok {
				enqueueReconcile(queue, secret)
			}
		},
		UpdateFunc: func(_, newObj any) {
			if secret, ok := newObj.(*corev1.Secret); ok {
				enqueueReconcile(queue, secret)
			}
		},
		DeleteFunc: func(obj any) {
			if secret := deletedSecret(obj); secret != nil {
				enqueueDelete(queue, secret)
			}
		},
	})

	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), secretInformer.HasSynced) {
		if ctx.Err() == nil {
			log.Printf("%s secret cache sync failed", mode)
		}
		return
	}

	for range 2 {
		go c.runSecretWorker(ctx, queue, secretInformer.GetIndexer(), mode, reconcile, handleDelete)
	}
	c.ready.Store(true)

	<-ctx.Done()
}

func enqueueReconcile(queue workqueue.TypedRateLimitingInterface[queueItem], secret *corev1.Secret) {
	queue.Add(queueItem{
		action:    queueActionReconcile,
		namespace: secret.Namespace,
		name:      secret.Name,
	})
}

func enqueueDelete(queue workqueue.TypedRateLimitingInterface[queueItem], secret *corev1.Secret) {
	queue.Add(queueItem{
		action:    queueActionDelete,
		namespace: secret.Namespace,
		name:      secret.Name,
		secret:    secret.DeepCopy(),
	})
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

func (c *controller) runSecretWorker(
	ctx context.Context,
	queue workqueue.TypedRateLimitingInterface[queueItem],
	indexer cache.Indexer,
	mode string,
	reconcile secretHandler,
	handleDelete secretHandler,
) {
	for c.processNextSecretItem(ctx, queue, indexer, mode, reconcile, handleDelete) {
	}
}

func (c *controller) processNextSecretItem(
	ctx context.Context,
	queue workqueue.TypedRateLimitingInterface[queueItem],
	indexer cache.Indexer,
	mode string,
	reconcile secretHandler,
	handleDelete secretHandler,
) bool {
	item, shutdown := queue.Get()
	if shutdown {
		return false
	}
	defer queue.Done(item)

	start := time.Now()
	var err error
	key := fmt.Sprintf("%s/%s", item.namespace, item.name)
	switch item.action {
	case queueActionReconcile:
		obj, exists, getErr := indexer.GetByKey(key)
		if getErr != nil {
			err = fmt.Errorf("index lookup %s: %w", key, getErr)
			break
		}
		if !exists {
			queue.Forget(item)
			return true
		}
		secret, ok := obj.(*corev1.Secret)
		if !ok {
			queue.Forget(item)
			log.Printf("ignoring index object for %s with unexpected type %T", key, obj)
			return true
		}
		err = reconcile(ctx, secret)
	case queueActionDelete:
		if item.secret == nil {
			queue.Forget(item)
			return true
		}
		_, exists, getErr := indexer.GetByKey(key)
		if getErr != nil {
			err = fmt.Errorf("index lookup %s: %w", key, getErr)
			break
		}
		if exists {
			// The Secret was recreated after this delete event. A stale delete
			// must not remove the newly reconciled target.
			queue.Forget(item)
			return true
		}
		err = handleDelete(ctx, item.secret)
	default:
		queue.Forget(item)
		log.Printf("ignoring queue item with unknown action %q", item.action)
		return true
	}

	if err != nil {
		if item.action == queueActionDelete {
			c.metrics.deleteErrors.Add(1)
			c.recordError(mode + "_delete_failed")
			log.Printf("%s delete %s failed: %v", mode, key, err)
		} else {
			c.metrics.reconcileErrors.Add(1)
			c.recordError(mode + "_reconcile_failed")
			log.Printf("%s reconcile %s failed: %v", mode, key, err)
		}
		queue.AddRateLimited(item)
		return true
	}

	queue.Forget(item)
	c.recordSuccess(time.Since(start))
	return true
}
