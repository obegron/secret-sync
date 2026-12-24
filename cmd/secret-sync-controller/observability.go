package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// keySet is a concurrency-safe set. The zero value is ready to use.
type keySet struct {
	mu   sync.Mutex
	keys map[string]struct{}
}

func (s *keySet) add(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys == nil {
		s.keys = map[string]struct{}{}
	}
	s.keys[key] = struct{}{}
}

func (s *keySet) remove(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.keys, key)
}

func (s *keySet) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.keys)
}

type metricsState struct {
	reconcileTotal     atomic.Uint64
	reconcileErrors    atomic.Uint64
	deleteTotal        atomic.Uint64
	deleteErrors       atomic.Uint64
	syncCreatedTotal   atomic.Uint64
	syncUpdatedTotal   atomic.Uint64
	syncRecreatedTotal atomic.Uint64
	syncDeletedTotal   atomic.Uint64
	eventNormalTotal   atomic.Uint64
	eventWarningTotal  atomic.Uint64
	eventErrorTotal    atomic.Uint64
	bridgePollSuccess  atomic.Uint64
	bridgePollErrors   atomic.Uint64
	lastSuccessUnix    atomic.Int64
	lastErrorUnix      atomic.Int64
	lastDurationNanos  atomic.Int64
	lastErrorCategory  atomic.Value
}

func (c *controller) recordSuccess(duration time.Duration) {
	c.metrics.lastSuccessUnix.Store(time.Now().Unix())
	c.metrics.lastDurationNanos.Store(duration.Nanoseconds())
}

func (c *controller) recordError(category string) {
	c.metrics.lastErrorUnix.Store(time.Now().Unix())
	if strings.TrimSpace(category) != "" {
		c.metrics.lastErrorCategory.Store(category)
	}
}

func (c *controller) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (c *controller) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	if !c.ready.Load() {
		http.Error(w, "not ready\n", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (c *controller) handleVersion(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(Version + "\n"))
}

func (c *controller) handleStatus(w http.ResponseWriter, _ *http.Request) {
	var lastError string
	if value := c.metrics.lastErrorCategory.Load(); value != nil {
		lastError, _ = value.(string)
	}

	payload := map[string]interface{}{
		"service":                controllerName,
		"version":                Version,
		"uptime_seconds":         time.Since(c.startedAt).Seconds(),
		"ready":                  c.ready.Load(),
		"sync_mode":              c.cfg.syncMode,
		"source_provider":        c.cfg.sourceProvider,
		"source_namespace":       c.cfg.sourceNamespace,
		"target_namespace":       c.cfg.targetNamespace,
		"bridge_base_url":        c.cfg.bridgeBaseURL,
		"last_success_unixtime":  c.metrics.lastSuccessUnix.Load(),
		"last_error_unixtime":    c.metrics.lastErrorUnix.Load(),
		"last_error_category":    lastError,
		"failing_sources":        c.failing.len(),
		"last_duration_seconds":  float64(c.metrics.lastDurationNanos.Load()) / float64(time.Second),
		"reconcile_total":        c.metrics.reconcileTotal.Load(),
		"reconcile_errors_total": c.metrics.reconcileErrors.Load(),
		"delete_total":           c.metrics.deleteTotal.Load(),
		"delete_errors_total":    c.metrics.deleteErrors.Load(),
		"sync_created_total":     c.metrics.syncCreatedTotal.Load(),
		"sync_updated_total":     c.metrics.syncUpdatedTotal.Load(),
		"sync_recreated_total":   c.metrics.syncRecreatedTotal.Load(),
		"sync_deleted_total":     c.metrics.syncDeletedTotal.Load(),
		"bridge_poll_successes":  c.metrics.bridgePollSuccess.Load(),
		"bridge_poll_errors":     c.metrics.bridgePollErrors.Load(),
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}

func (c *controller) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	writeMetric(w, "secret_sync_reconcile_total", "counter", c.metrics.reconcileTotal.Load())
	writeMetric(w, "secret_sync_reconcile_errors_total", "counter", c.metrics.reconcileErrors.Load())
	writeMetric(w, "secret_sync_delete_total", "counter", c.metrics.deleteTotal.Load())
	writeMetric(w, "secret_sync_delete_errors_total", "counter", c.metrics.deleteErrors.Load())
	writeMetric(w, "secret_sync_created_total", "counter", c.metrics.syncCreatedTotal.Load())
	writeMetric(w, "secret_sync_updated_total", "counter", c.metrics.syncUpdatedTotal.Load())
	writeMetric(w, "secret_sync_recreated_total", "counter", c.metrics.syncRecreatedTotal.Load())
	writeMetric(w, "secret_sync_deleted_total", "counter", c.metrics.syncDeletedTotal.Load())
	writeMetric(w, "secret_sync_event_normal_total", "counter", c.metrics.eventNormalTotal.Load())
	writeMetric(w, "secret_sync_event_warning_total", "counter", c.metrics.eventWarningTotal.Load())
	writeMetric(w, "secret_sync_event_error_total", "counter", c.metrics.eventErrorTotal.Load())
	writeMetric(w, "secret_sync_bridge_poll_success_total", "counter", c.metrics.bridgePollSuccess.Load())
	writeMetric(w, "secret_sync_bridge_poll_error_total", "counter", c.metrics.bridgePollErrors.Load())
	writeMetric(w, "secret_sync_last_success_unixtime", "gauge", c.metrics.lastSuccessUnix.Load())
	writeMetric(w, "secret_sync_last_error_unixtime", "gauge", c.metrics.lastErrorUnix.Load())
	writeMetric(w, "secret_sync_last_duration_seconds", "gauge", float64(c.metrics.lastDurationNanos.Load())/float64(time.Second))
	writeMetric(w, "secret_sync_failing_sources", "gauge", c.failing.len())
	writeMetric(w, "secret_sync_ready", "gauge", boolToMetric(c.ready.Load()))
	fmt.Fprintf(w, "# TYPE secret_sync_mode_info gauge\nsecret_sync_mode_info{mode=%q,source_provider=%q} 1\n", c.cfg.syncMode, c.cfg.sourceProvider)
	fmt.Fprintf(w, "# TYPE secret_sync_build_info gauge\nsecret_sync_build_info{version=%q} 1\n", Version)
}

func writeMetric(w io.Writer, name, kind string, value any) {
	fmt.Fprintf(w, "# TYPE %s %s\n%s %v\n", name, kind, name, value)
}

func boolToMetric(value bool) int {
	if value {
		return 1
	}
	return 0
}
