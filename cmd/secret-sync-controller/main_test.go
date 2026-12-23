package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"k8s.io/client-go/kubernetes/fake"
)

func TestHTTPHandlerRoutes(t *testing.T) {
	ctrl := &controller{hostClient: fake.NewSimpleClientset(), cfg: runtimeConfig{syncMode: modeSource, sourceNamespace: "source-ns"}}
	handler := ctrl.httpHandler()
	tests := []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodGet, "/readyz", http.StatusServiceUnavailable},
		{http.MethodGet, "/metrics", http.StatusOK},
		{http.MethodGet, "/bridge/v1/secrets", http.StatusUnauthorized},
		{http.MethodPost, "/bridge/v1/secrets", http.StatusMethodNotAllowed},
		{http.MethodGet, "/openid/v1/jwks", http.StatusNotFound},
	}
	for _, tt := range tests {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
		if rec.Code != tt.want {
			t.Errorf("%s %s = %d, want %d", tt.method, tt.path, rec.Code, tt.want)
		}
		if tt.path == "/metrics" && !strings.Contains(rec.Body.String(), "# TYPE secret_sync_reconcile_total counter\nsecret_sync_reconcile_total 0\n") {
			t.Errorf("unexpected metrics output:\n%s", rec.Body.String())
		}
	}
}

func TestServeHTTPReportsListenFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	ctrl := &controller{cfg: runtimeConfig{metricsBindAddress: listener.Addr().String()}}
	if err := ctrl.serveHTTP(context.Background()); err == nil {
		t.Fatal("serveHTTP() expected error for an address in use")
	}
}
