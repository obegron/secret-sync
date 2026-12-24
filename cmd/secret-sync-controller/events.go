package main

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// warningRepeatInterval is below the default event TTL of one hour, so a warning
// stays visible for as long as the problem exists.
const warningRepeatInterval = 30 * time.Minute

// warningLimiter keeps retries of the same failure from flooding a source with
// identical events. The zero value is ready to use.
type warningLimiter struct {
	mu   sync.Mutex
	sent map[string]map[string]time.Time
}

func (l *warningLimiter) allow(sourceKey, warning string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if last, ok := l.sent[sourceKey][warning]; ok && now.Sub(last) < warningRepeatInterval {
		return false
	}
	if l.sent == nil {
		l.sent = map[string]map[string]time.Time{}
	}
	if l.sent[sourceKey] == nil {
		l.sent[sourceKey] = map[string]time.Time{}
	}
	l.sent[sourceKey][warning] = now
	return true
}

// reset forgets a source once it synced or is gone, so a new failure is reported
// right away.
func (l *warningLimiter) reset(sourceKey string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.sent, sourceKey)
}

func (c *controller) emitWarningEvent(ctx context.Context, src *corev1.Secret, reason, message string) {
	if !c.warnings.allow(sourceKey(src), reason+"\n"+message, time.Now()) {
		return
	}
	c.emitEvent(ctx, src, corev1.EventTypeWarning, reason, message)
}

func (c *controller) emitNormalEvent(ctx context.Context, src *corev1.Secret, reason, message string) {
	c.emitEvent(ctx, src, corev1.EventTypeNormal, reason, message)
}

func (c *controller) logReconcileAction(action string, src *corev1.Secret, targetID, targetNamespace, targetName string) {
	if !c.cfg.logReconcileActions {
		return
	}
	log.Printf(
		"reconcile %s source=%s/%s target=%s targetSecret=%s/%s",
		action,
		src.Namespace,
		src.Name,
		targetID,
		targetNamespace,
		targetName,
	)
}

func (c *controller) logVerbosef(format string, args ...interface{}) {
	if !c.cfg.logVerbose {
		return
	}
	log.Printf(format, args...)
}

func (c *controller) emitEvent(ctx context.Context, src *corev1.Secret, eventType, reason, message string) {
	if c.cfg.syncMode == modePull && c.cfg.sourceProvider == sourceProviderBridge {
		return
	}
	eventClient := c.hostClient
	if c.cfg.syncMode == modePush && c.localClient != nil {
		eventClient = c.localClient
	}

	event := &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: fmt.Sprintf("%s-", src.Name),
			Namespace:    src.Namespace,
		},
		InvolvedObject: corev1.ObjectReference{
			Kind:       "Secret",
			Namespace:  src.Namespace,
			Name:       src.Name,
			UID:        src.UID,
			APIVersion: "v1",
		},
		Reason:  reason,
		Message: message,
		Type:    eventType,
		Source: corev1.EventSource{
			Component: controllerName,
		},
		FirstTimestamp: metav1.Now(),
		LastTimestamp:  metav1.Now(),
		Count:          1,
	}

	if _, err := eventClient.CoreV1().Events(src.Namespace).Create(ctx, event, metav1.CreateOptions{}); err != nil {
		c.metrics.eventErrorTotal.Add(1)
		log.Printf("emit event %s/%s failed: %v", src.Namespace, src.Name, err)
		return
	}

	if eventType == corev1.EventTypeWarning {
		c.metrics.eventWarningTotal.Add(1)
	} else {
		c.metrics.eventNormalTotal.Add(1)
	}
}
