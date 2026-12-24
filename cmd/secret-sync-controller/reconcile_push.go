package main

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
)

func (c *controller) reconcile(ctx context.Context, src *corev1.Secret) error {
	if !syncEnabled(src) {
		c.logVerbosef("skip reconcile source=%s/%s: %s is %q", src.Namespace, src.Name, labelSyncEnabled, src.Labels[labelSyncEnabled])
		return nil
	}
	c.metrics.reconcileTotal.Add(1)

	targets, err := resolvePushTargets(src)
	if err != nil {
		msg := fmt.Sprintf("invalid %s annotation: %v", annSyncTargets, err)
		c.logVerbosef("reject reconcile source=%s/%s: %s", src.Namespace, src.Name, msg)
		c.emitWarningEvent(ctx, src, eventReasonConfigInvalid, msg)
		return permanentError{errors.New(msg)}
	}

	checksum, err := secretChecksum(src)
	if err != nil {
		return fmt.Errorf("compute checksum: %w", err)
	}

	var errs []error
	for _, target := range targets {
		targetErr := c.validateTargetForSource(src, target)
		if targetErr == nil {
			targetErr = c.checkProtectedNamespace(target)
		}
		if targetErr != nil {
			c.logVerbosef("block target source=%s/%s target=%s: %v", src.Namespace, src.Name, target.ID(), targetErr)
			c.emitWarningEvent(ctx, src, eventReasonTargetBlocked, targetErr.Error())
			errs = append(errs, permanentError{targetErr})
			continue
		}

		if targetErr := c.reconcileTarget(ctx, src, target, checksum); targetErr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", target.ID(), targetErr))
		}
	}

	return joinErrors(errs)
}

func (c *controller) handleDelete(ctx context.Context, src *corev1.Secret, targets []syncTarget) error {
	return c.deleteTargets(ctx, c.hostClient, c.validateTargetForSource, src, targets)
}

func resolvePushTargets(src *corev1.Secret) ([]syncTarget, error) {
	return parseTargets(src.Annotations[annSyncTargets])
}

func (c *controller) validateTargetForSource(src *corev1.Secret, target syncTarget) error {
	if target.Kind != targetKindCluster {
		return fmt.Errorf("target %q is blocked: push mode only allows kind=%s", target.ID(), targetKindCluster)
	}
	// With HOST_KUBECONFIG the targets live in another cluster, where the same
	// namespace name is a different namespace.
	if c.cfg.hostKubeconfig == "" && target.Namespace == src.Namespace {
		return fmt.Errorf("target %q points to source namespace %q and is not allowed", target.ID(), src.Namespace)
	}
	if c.cfg.pullNamespaceIsolation {
		return fmt.Errorf("target %q is blocked: PULL_NAMESPACE_ISOLATION is only supported in pull mode", target.ID())
	}
	if len(c.allowedTargetIDs) > 0 && !c.isTargetAllowed(target) {
		return fmt.Errorf("target %q is blocked by ALLOWED_SYNC_TARGETS", target.ID())
	}
	return nil
}
