package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"secret-sync-controller/internal/auth"
)

type bridgeSecretList struct {
	Items []bridgeSecret `json:"items"`
}

type bridgeSecret struct {
	Namespace   string            `json:"namespace"`
	Name        string            `json:"name"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Type        corev1.SecretType `json:"type"`
	Data        map[string][]byte `json:"data,omitempty"`
	Immutable   *bool             `json:"immutable,omitempty"`
}

func (b bridgeSecret) toSecret() *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   b.Namespace,
			Name:        b.Name,
			Labels:      b.Labels,
			Annotations: b.Annotations,
		},
		Type:      b.Type,
		Data:      b.Data,
		Immutable: b.Immutable,
	}
}

// bridgeSecretFromCore exposes only the metadata the other side needs. Other
// annotations may hold sensitive data, such as last-applied-configuration.
func bridgeSecretFromCore(secret *corev1.Secret) bridgeSecret {
	return bridgeSecret{
		Namespace:   secret.Namespace,
		Name:        secret.Name,
		Labels:      onlyKeys(secret.Labels, labelSyncEnabled),
		Annotations: onlyKeys(secret.Annotations, annSyncTargets, annDeletePolicy),
		Type:        secret.Type,
		Data:        secret.Data,
		Immutable:   secret.Immutable,
	}
}

func onlyKeys(values map[string]string, keys ...string) map[string]string {
	result := map[string]string{}
	for _, key := range keys {
		if value, ok := values[key]; ok {
			result[key] = value
		}
	}
	return result
}

func (c *controller) runPullBridge(ctx context.Context) {
	tracker := newSourceTracker()
	adopted := false
	for {
		start := time.Now()
		if !adopted {
			// Nothing is deleted before the next successful fetch, which
			// provides the complete list of sources.
			_, adopted = c.adoptCopiesOnce(ctx, c.localClient, tracker)
		}
		if err := c.syncBridgePull(ctx, tracker); err != nil {
			log.Printf("bridge pull sync failed: %v", err)
		} else {
			c.recordSuccess(time.Since(start))
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(c.cfg.bridgePollInterval):
		}
	}
}

// syncBridgePull runs one poll. Sources that fail stay in the tracker, so both
// their updates and their deletes are retried on the next poll.
func (c *controller) syncBridgePull(ctx context.Context, tracker *sourceTracker) error {
	secrets, err := c.fetchBridgeSecrets(ctx)
	if err != nil {
		c.metrics.bridgePollErrors.Add(1)
		c.recordError("bridge_poll_failed")
		return err
	}
	// A completed fetch means the bridge dependency is reachable even when an
	// individual Secret has a reconciliation error.
	c.metrics.bridgePollSuccess.Add(1)
	c.ready.Store(true)
	c.logVerbosef("bridge poll succeeded baseURL=%s secrets=%d", c.cfg.bridgeBaseURL, len(secrets))

	s := c.pullSync()
	current := make(map[string]struct{}, len(secrets))
	var errs []error
	for _, src := range secrets {
		key := sourceKey(src)
		current[key] = struct{}{}
		if err := c.syncSource(ctx, s, tracker, key, src); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", key, err))
		}
	}
	for _, key := range tracker.keys() {
		if _, ok := current[key]; ok {
			continue
		}
		if err := c.syncSource(ctx, s, tracker, key, nil); err != nil {
			errs = append(errs, fmt.Errorf("%s delete: %w", key, err))
		}
	}
	return joinErrors(errs)
}

func (c *controller) fetchBridgeSecrets(ctx context.Context) ([]*corev1.Secret, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.cfg.bridgeBaseURL, "/")+"/bridge/v1/secrets", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.bridgeHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("bridge endpoint returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var payload bridgeSecretList
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode bridge response: %w", err)
	}
	if payload.Items == nil {
		// An unrelated JSON response must not look like "every source is gone".
		return nil, errors.New("bridge response has no items list")
	}
	result := make([]*corev1.Secret, 0, len(payload.Items))
	for _, item := range payload.Items {
		result = append(result, item.toSecret())
	}
	return result, nil
}

func newBridgeHTTPClient(caFile, tokenFile string) (*http.Client, error) {
	return auth.NewBearerTokenFileClient(tokenFile, caFile, 15*time.Second)
}
