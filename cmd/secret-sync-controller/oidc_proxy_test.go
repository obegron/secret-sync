package main

import "testing"

func TestLocalKubernetesAPIBaseSupportsIPv6(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "2001:db8::1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	if got, want := localKubernetesAPIBase(), "https://[2001:db8::1]:443"; got != want {
		t.Fatalf("localKubernetesAPIBase() = %q, want %q", got, want)
	}
}

func TestLocalKubernetesAPIBaseRequiresHostAndPort(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	if got := localKubernetesAPIBase(); got != "" {
		t.Fatalf("localKubernetesAPIBase() = %q, want empty", got)
	}
}
