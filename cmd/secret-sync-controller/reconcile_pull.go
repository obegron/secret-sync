package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

func (c *controller) reconcilePull(ctx context.Context, src *corev1.Secret) error {
	if !syncEnabled(src) {
		c.logVerbosef("skip pull reconcile source=%s/%s: %s is %q", src.Namespace, src.Name, labelSyncEnabled, src.Labels[labelSyncEnabled])
		return nil
	}
	c.metrics.reconcileTotal.Add(1)

	targets, err := c.resolvePullTargets(src)
	if err != nil {
		msg := fmt.Sprintf("invalid pull targets for %s/%s: %v", src.Namespace, src.Name, err)
		c.logVerbosef("reject pull reconcile source=%s/%s: %s", src.Namespace, src.Name, msg)
		c.emitWarningEvent(ctx, src, eventReasonConfigInvalid, msg)
		return permanentError{errors.New(msg)}
	}

	checksum, err := secretChecksum(src)
	if err != nil {
		return fmt.Errorf("compute checksum: %w", err)
	}

	var errs []error
	for _, target := range targets {
		targetErr := c.validatePullTarget(src, target)
		if targetErr == nil {
			targetErr = c.checkProtectedNamespace(target)
		}
		if targetErr != nil {
			c.logVerbosef("block pull target source=%s/%s target=%s: %v", src.Namespace, src.Name, target.ID(), targetErr)
			c.emitWarningEvent(ctx, src, eventReasonTargetBlocked, targetErr.Error())
			errs = append(errs, permanentError{targetErr})
			continue
		}
		if targetErr := c.reconcileIntoNamespace(ctx, c.localClient, src, target.Namespace, target.targetName(src.Name), target.ID(), checksum); targetErr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", target.ID(), targetErr))
		}
	}

	return joinErrors(errs)
}

func (c *controller) handleDeletePull(ctx context.Context, src *corev1.Secret, targets []syncTarget) error {
	return c.deleteTargets(ctx, c.localClient, c.validatePullTarget, src, targets)
}

func (c *controller) resolvePullTargets(src *corev1.Secret) ([]syncTarget, error) {
	raw := strings.TrimSpace(src.Annotations[annSyncTargets])
	if raw == "" {
		return []syncTarget{{Kind: targetKindCluster, Namespace: c.cfg.targetNamespace}}, nil
	}
	return parseTargets(raw)
}

func (c *controller) validatePullTarget(src *corev1.Secret, target syncTarget) error {
	if target.Kind != targetKindCluster {
		return fmt.Errorf("target %q is blocked: pull mode only allows kind=%s", target.ID(), targetKindCluster)
	}
	if c.cfg.pullNamespaceIsolation {
		if c.cfg.podNamespace == "" {
			return fmt.Errorf("target %q is blocked: PULL_NAMESPACE_ISOLATION requires POD_NAMESPACE", target.ID())
		}
		if target.Namespace != c.cfg.podNamespace {
			return fmt.Errorf("target %q is blocked: PULL_NAMESPACE_ISOLATION only allows namespace %q", target.ID(), c.cfg.podNamespace)
		}
	}
	if !c.cfg.pullsFromRemoteCluster() && target.Namespace == src.Namespace {
		return fmt.Errorf("target %q points to source namespace %q and is not allowed in same-cluster pull mode", target.ID(), src.Namespace)
	}
	if len(c.allowedTargetIDs) > 0 && !c.isTargetAllowed(target) {
		return fmt.Errorf("target %q is blocked by ALLOWED_SYNC_TARGETS", target.ID())
	}
	return nil
}
