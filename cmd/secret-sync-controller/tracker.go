package main

import (
	"context"
	"errors"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
)

// sourceSync bundles the mode-specific steps for keeping targets in line with a
// source Secret.
type sourceSync struct {
	mode         string
	reconcile    func(context.Context, *corev1.Secret) error
	targets      func(*corev1.Secret) ([]syncTarget, error)
	handleDelete func(context.Context, *corev1.Secret, []syncTarget) error
	targetClient kubernetes.Interface
}

// sourceTracker remembers every target a source Secret has asked for, so copies
// can be removed when a target is dropped, not only when the source is deleted.
// It is in-memory only; adoptCopies refills it from the existing copies at startup.
type sourceTracker struct {
	mu      sync.Mutex
	sources map[string]*trackedSource
}

type trackedSource struct {
	last    *corev1.Secret
	targets map[string]syncTarget
}

func newSourceTracker() *sourceTracker {
	return &sourceTracker{sources: map[string]*trackedSource{}}
}

func sourceKey(secret *corev1.Secret) string {
	return secret.Namespace + "/" + secret.Name
}

func syncEnabled(secret *corev1.Secret) bool {
	return secret != nil && secret.Labels[labelSyncEnabled] == "true"
}

// observe records the targets of an enabled source. Unparsable targets are
// ignored so that a typo never causes existing copies to be deleted.
func (t *sourceTracker) observe(src *corev1.Secret, resolve func(*corev1.Secret) ([]syncTarget, error)) {
	if !syncEnabled(src) {
		return
	}
	targets, err := resolve(src)

	t.mu.Lock()
	defer t.mu.Unlock()
	entry := t.sources[sourceKey(src)]
	if entry == nil {
		entry = &trackedSource{targets: map[string]syncTarget{}}
		t.sources[sourceKey(src)] = entry
	}
	entry.last = src
	if err != nil {
		return
	}
	for _, target := range targets {
		entry.targets[target.objectKey(src.Name)] = target
	}
}

// adopt adds a target known only from an existing copy. src stands in for the
// source until, or unless, the real one is observed.
func (t *sourceTracker) adopt(src *corev1.Secret, target syncTarget) {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry := t.sources[sourceKey(src)]
	if entry == nil {
		entry = &trackedSource{last: src, targets: map[string]syncTarget{}}
		t.sources[sourceKey(src)] = entry
	}
	if _, ok := entry.targets[target.objectKey(src.Name)]; !ok {
		entry.targets[target.objectKey(src.Name)] = target
	}
}

func (t *sourceTracker) get(key string) (*corev1.Secret, []syncTarget) {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry := t.sources[key]
	if entry == nil {
		return nil, nil
	}
	targets := make([]syncTarget, 0, len(entry.targets))
	for _, target := range entry.targets {
		targets = append(targets, target)
	}
	return entry.last, targets
}

func (t *sourceTracker) keys() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	keys := make([]string, 0, len(t.sources))
	for key := range t.sources {
		keys = append(keys, key)
	}
	return keys
}

func (t *sourceTracker) forget(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.sources, key)
}

func (t *sourceTracker) forgetTargets(src *corev1.Secret, targets []syncTarget) {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry := t.sources[sourceKey(src)]
	if entry == nil {
		return
	}
	for _, target := range targets {
		delete(entry.targets, target.objectKey(src.Name))
	}
}

// syncSource brings all targets of one source in line with its current state.
// current is nil when the source no longer exists. Calls for the same key must
// not overlap.
func (c *controller) syncSource(ctx context.Context, s sourceSync, tracker *sourceTracker, key string, current *corev1.Secret) error {
	err := c.syncTargets(ctx, s, tracker, key, current)
	if err != nil {
		c.failing.add(key)
		return err
	}
	c.failing.remove(key)
	c.warnings.reset(key)
	return nil
}

func (c *controller) syncTargets(ctx context.Context, s sourceSync, tracker *sourceTracker, key string, current *corev1.Secret) error {
	if !syncEnabled(current) {
		last, targets := tracker.get(key)
		if last == nil {
			return nil
		}
		c.metrics.deleteTotal.Add(1)
		if err := s.handleDelete(ctx, last, targets); err != nil {
			c.metrics.deleteErrors.Add(1)
			c.recordError(s.mode + "_delete_failed")
			return err
		}
		tracker.forget(key)
		return nil
	}

	tracker.observe(current, s.targets)
	var errs []error
	if err := s.reconcile(ctx, current); err != nil {
		c.metrics.reconcileErrors.Add(1)
		c.recordError(s.mode + "_reconcile_failed")
		errs = append(errs, err)
	}
	if err := c.pruneTargets(ctx, s, tracker, key, current); err != nil {
		c.metrics.deleteErrors.Add(1)
		c.recordError(s.mode + "_delete_failed")
		errs = append(errs, err)
	}
	return joinErrors(errs)
}

// pruneTargets removes copies from targets the source no longer lists.
func (c *controller) pruneTargets(ctx context.Context, s sourceSync, tracker *sourceTracker, key string, current *corev1.Secret) error {
	desired, err := s.targets(current)
	if err != nil {
		return nil // reported by reconcile; keep existing copies
	}
	wanted := make(map[string]struct{}, len(desired))
	for _, target := range desired {
		wanted[target.objectKey(current.Name)] = struct{}{}
	}

	_, tracked := tracker.get(key)
	var stale []syncTarget
	for _, target := range tracked {
		if _, ok := wanted[target.objectKey(current.Name)]; !ok {
			stale = append(stale, target)
		}
	}
	if len(stale) == 0 {
		return nil
	}
	if err := s.handleDelete(ctx, current, stale); err != nil {
		return err
	}
	tracker.forgetTargets(current, stale)
	return nil
}

// permanentError marks a failure that retrying cannot fix: the source Secret or
// the controller configuration has to change first.
type permanentError struct{ error }

func (e permanentError) Unwrap() error { return e.error }

func isPermanent(err error) bool {
	var permanent permanentError
	return errors.As(err, &permanent)
}

// joinErrors combines errors on one line. The result is permanent only when
// every error is.
func joinErrors(errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	permanent := true
	messages := make([]string, 0, len(errs))
	for _, err := range errs {
		permanent = permanent && isPermanent(err)
		messages = append(messages, err.Error())
	}
	joined := errors.New(strings.Join(messages, "; "))
	if permanent {
		return permanentError{joined}
	}
	return joined
}
