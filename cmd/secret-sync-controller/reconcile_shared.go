package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

func (c *controller) reconcileTarget(ctx context.Context, src *corev1.Secret, target syncTarget, checksum string) error {
	targetClient, err := c.targetClient(target)
	if err != nil {
		return err
	}

	return c.reconcileIntoNamespace(ctx, targetClient, src, target.Namespace, target.targetName(src.Name), target.ID(), checksum)
}

func (c *controller) reconcileIntoNamespace(ctx context.Context, targetClient kubernetes.Interface, src *corev1.Secret, targetNamespace, targetName, targetID, checksum string) error {
	expectedSourceRef := fmt.Sprintf("%s/%s", src.Namespace, src.Name)
	existing, err := targetClient.CoreV1().Secrets(targetNamespace).Get(ctx, targetName, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("get target secret: %w", err)
	}

	desired := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      targetName,
			Namespace: targetNamespace,
		},
		Type:      src.Type,
		Data:      src.Data,
		Immutable: src.Immutable,
	}

	if apierrors.IsNotFound(err) {
		desired.Labels, desired.Annotations = c.managedMetadata(desired.ObjectMeta, src, checksum)
		_, createErr := targetClient.CoreV1().Secrets(targetNamespace).Create(ctx, desired, metav1.CreateOptions{})
		if apierrors.IsNotFound(createErr) {
			msg := fmt.Sprintf("target namespace %q not found for %q", targetNamespace, targetID)
			c.logVerbosef("target missing source=%s/%s target=%s: %s", src.Namespace, src.Name, targetID, msg)
			c.emitWarningEvent(ctx, src, eventReasonTargetMissing, msg)
			return errors.New(msg)
		}
		if createErr == nil {
			c.metrics.syncCreatedTotal.Add(1)
			c.emitNormalEvent(ctx, src, eventReasonCreated, fmt.Sprintf("synced secret to %s", targetID))
			c.logReconcileAction("created", src, targetID, targetNamespace, targetName)
		}
		return createErr
	}

	if err := ensureManagedTarget(existing, expectedSourceRef); err != nil {
		msg := fmt.Sprintf("target %q ownership conflict: %v", targetID, err)
		c.logVerbosef("ownership conflict source=%s/%s target=%s: %s", src.Namespace, src.Name, targetID, msg)
		c.emitWarningEvent(ctx, src, eventReasonTargetOwned, msg)
		return errors.New(msg)
	}
	desired.Labels, desired.Annotations = c.managedMetadata(existing.ObjectMeta, src, checksum)

	existingChecksum, err := secretChecksum(existing)
	if err != nil {
		return fmt.Errorf("compute existing target checksum: %w", err)
	}
	if existingChecksum == checksum {
		if !maps.Equal(existing.Labels, desired.Labels) || !maps.Equal(existing.Annotations, desired.Annotations) {
			// Allowed for immutable Secrets too, so this never needs a recreate.
			existing.Labels, existing.Annotations = desired.Labels, desired.Annotations
			if _, err := targetClient.CoreV1().Secrets(targetNamespace).Update(ctx, existing, metav1.UpdateOptions{}); err != nil {
				return fmt.Errorf("update target metadata: %w", err)
			}
			c.logReconcileAction("updated metadata", src, targetID, targetNamespace, targetName)
			return nil
		}
		c.logVerbosef("skip update source=%s/%s target=%s targetSecret=%s/%s: checksum unchanged", src.Namespace, src.Name, targetID, targetNamespace, targetName)
		return nil
	}

	// Kubernetes rejects changes to immutable Secrets and to the type of any
	// Secret, so both need a recreate.
	if (existing.Immutable != nil && *existing.Immutable) || existing.Type != desired.Type {
		if delErr := deleteTargetSecret(ctx, targetClient, existing); delErr != nil && !apierrors.IsNotFound(delErr) {
			return fmt.Errorf("delete secret before recreate: %w", delErr)
		}
		_, createErr := targetClient.CoreV1().Secrets(targetNamespace).Create(ctx, desired, metav1.CreateOptions{})
		if createErr == nil {
			c.metrics.syncRecreatedTotal.Add(1)
			c.emitNormalEvent(ctx, src, eventReasonUpdated, fmt.Sprintf("recreated synced secret in %s", targetID))
			c.logReconcileAction("recreated", src, targetID, targetNamespace, targetName)
		}
		return createErr
	}

	existing.Data = desired.Data
	existing.Immutable = desired.Immutable
	existing.Labels, existing.Annotations = desired.Labels, desired.Annotations
	_, updateErr := targetClient.CoreV1().Secrets(targetNamespace).Update(ctx, existing, metav1.UpdateOptions{})
	if updateErr == nil {
		c.metrics.syncUpdatedTotal.Add(1)
		c.emitNormalEvent(ctx, src, eventReasonUpdated, fmt.Sprintf("updated synced secret in %s", targetID))
		c.logReconcileAction("updated", src, targetID, targetNamespace, targetName)
	}
	return updateErr
}

// deleteTargets removes the copies of src from the given targets, honouring the
// delete policy. Secrets this controller does not own are left alone.
func (c *controller) deleteTargets(
	ctx context.Context,
	targetClient kubernetes.Interface,
	validate func(*corev1.Secret, syncTarget) error,
	src *corev1.Secret,
	targets []syncTarget,
) error {
	retain := c.deletePolicyFor(src) == "retain"
	if retain {
		c.logVerbosef("retain targets of source=%s/%s due to delete policy", src.Namespace, src.Name)
		if c.instanceID == "" {
			return nil
		}
	}

	var errs []error
	for _, target := range targets {
		if err := validate(src, target); err != nil {
			c.logVerbosef("skip delete source=%s/%s target=%s: %v", src.Namespace, src.Name, target.ID(), err)
			continue
		}

		targetName := target.targetName(src.Name)
		existing, err := targetClient.CoreV1().Secrets(target.Namespace).Get(ctx, targetName, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", target.ID(), err))
			continue
		}
		if err := ensureManagedTarget(existing, sourceKey(src)); err != nil {
			c.logVerbosef("skip delete source=%s/%s target=%s: not owned: %v", src.Namespace, src.Name, target.ID(), err)
			continue
		}

		if retain {
			// Without the label the startup check no longer considers this copy.
			if _, ok := existing.Labels[labelInstance]; !ok {
				continue
			}
			delete(existing.Labels, labelInstance)
			_, err := targetClient.CoreV1().Secrets(target.Namespace).Update(ctx, existing, metav1.UpdateOptions{})
			if err != nil && !apierrors.IsNotFound(err) {
				errs = append(errs, fmt.Errorf("%s: release retained copy: %w", target.ID(), err))
			}
			continue
		}

		err = deleteTargetSecret(ctx, targetClient, existing)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", target.ID(), err))
			continue
		}
		c.metrics.syncDeletedTotal.Add(1)
		c.logReconcileAction("deleted", src, target.ID(), target.Namespace, targetName)
	}
	return joinErrors(errs)
}

func (c *controller) deletePolicyFor(src *corev1.Secret) string {
	raw := src.Annotations[annDeletePolicy]
	policy := normalizeDeletePolicy(raw)
	if policy != "" {
		return policy
	}
	if strings.TrimSpace(raw) != "" {
		c.logVerbosef("invalid delete policy source=%s/%s: %q, falling back to default %q", src.Namespace, src.Name, raw, c.cfg.defaultDeletePolicy)
	}
	return c.cfg.defaultDeletePolicy
}

// deleteTargetSecret deletes exactly the object that was inspected, not a Secret
// that replaced it in the meantime.
func deleteTargetSecret(ctx context.Context, client kubernetes.Interface, existing *corev1.Secret) error {
	options := metav1.DeleteOptions{}
	if existing.UID != "" {
		options.Preconditions = metav1.NewUIDPreconditions(string(existing.UID))
	}
	return client.CoreV1().Secrets(existing.Namespace).Delete(ctx, existing.Name, options)
}

// checkProtectedNamespace blocks the namespaces reserved for Kubernetes unless an
// administrator listed them. Otherwise a user who can only edit Secrets in one
// namespace could, for example, create a bootstrap token in kube-system. It is
// not applied to deletes, so copies made before this check can be cleaned up.
func (c *controller) checkProtectedNamespace(target syncTarget) error {
	if !strings.HasPrefix(target.Namespace, "kube-") || c.isTargetAllowed(target) {
		return nil
	}
	if c.cfg.syncMode == modePull && target.Namespace == c.cfg.targetNamespace {
		return nil
	}
	return fmt.Errorf("target %q is blocked: %s is a system namespace; add it to ALLOWED_SYNC_TARGETS to allow it", target.ID(), target.Namespace)
}

func (c *controller) isTargetAllowed(target syncTarget) bool {
	if _, ok := c.allowedTargetIDs[target.ID()]; ok {
		return true
	}
	if target.Name != "" {
		if _, ok := c.allowedTargetIDs[target.namespaceID()]; ok {
			return true
		}
	}
	return false
}

func (c *controller) targetClient(target syncTarget) (kubernetes.Interface, error) {
	switch target.Kind {
	case targetKindCluster:
		return c.hostClient, nil
	default:
		return nil, fmt.Errorf("unsupported target kind %q", target.Kind)
	}
}

func ensureManagedTarget(existing *corev1.Secret, expectedSourceRef string) error {
	managedBy := existing.Annotations[annManagedBy]
	sourceRef := existing.Annotations[annSourceRef]

	if managedBy != controllerName {
		return fmt.Errorf("%s=%q (expected %q)", annManagedBy, managedBy, controllerName)
	}
	if sourceRef != expectedSourceRef {
		return fmt.Errorf("%s=%q (expected %q)", annSourceRef, sourceRef, expectedSourceRef)
	}

	return nil
}

func secretChecksum(secret *corev1.Secret) (string, error) {
	payload := struct {
		Type      corev1.SecretType `json:"type"`
		Data      map[string][]byte `json:"data"`
		Immutable *bool             `json:"immutable,omitempty"`
	}{
		Type:      secret.Type,
		Data:      secret.Data,
		Immutable: secret.Immutable,
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}
