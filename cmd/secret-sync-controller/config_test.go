package main

import (
	"strings"
	"testing"
)

func TestLoadRuntimeConfigValidation(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*testing.T)
		wantError string
	}{
		{
			name: "valid defaults",
		},
		{
			name: "invalid default delete policy",
			configure: func(t *testing.T) {
				t.Setenv("DEFAULT_DELETE_POLICY", "purge")
			},
			wantError: "invalid DEFAULT_DELETE_POLICY",
		},
		{
			name: "non-positive bridge interval",
			configure: func(t *testing.T) {
				t.Setenv("BRIDGE_POLL_INTERVAL", "0s")
			},
			wantError: "BRIDGE_POLL_INTERVAL must be greater than zero",
		},
		{
			name: "pull isolation in push mode",
			configure: func(t *testing.T) {
				t.Setenv("PULL_NAMESPACE_ISOLATION", "true")
			},
			wantError: "only supported when SYNC_MODE=pull",
		},
		{
			name: "invalid source namespace",
			configure: func(t *testing.T) {
				t.Setenv("SOURCE_NAMESPACE", "Not_A_Namespace")
			},
			wantError: "invalid SOURCE_NAMESPACE",
		},
		{
			name: "negative resync interval",
			configure: func(t *testing.T) {
				t.Setenv("RESYNC_INTERVAL", "-1s")
			},
			wantError: "RESYNC_INTERVAL must not be negative",
		},
		{
			name: "bridge provider in push mode",
			configure: func(t *testing.T) {
				t.Setenv("SOURCE_PROVIDER", sourceProviderBridge)
			},
			wantError: "only supported when SYNC_MODE=pull",
		},
		{
			name: "source mode defaults to pod namespace",
			configure: func(t *testing.T) {
				t.Setenv("SYNC_MODE", modeSource)
				t.Setenv("POD_NAMESPACE", "app")
			},
		},
		{
			name: "source mode requires allowed subjects",
			configure: func(t *testing.T) {
				t.Setenv("SYNC_MODE", modeSource)
				t.Setenv("SOURCE_NAMESPACE", "app")
				t.Setenv("BRIDGE_TRUST_ISSUERS", "https://issuer.example.com")
			},
			wantError: "requires BRIDGE_ALLOWED_SUBJECTS",
		},
		{
			name: "source mode can allow all subjects explicitly",
			configure: func(t *testing.T) {
				t.Setenv("SYNC_MODE", modeSource)
				t.Setenv("SOURCE_NAMESPACE", "app")
				t.Setenv("BRIDGE_TRUST_ISSUERS", "https://issuer.example.com")
				t.Setenv("BRIDGE_ALLOWED_SUBJECTS", "*")
			},
		},
		{
			name: "same-named namespaces in same-cluster pull",
			configure: func(t *testing.T) {
				t.Setenv("SYNC_MODE", modePull)
				t.Setenv("SOURCE_NAMESPACE", "app")
				t.Setenv("TARGET_NAMESPACE", "app")
			},
			wantError: "cannot be the same",
		},
		{
			name: "same-named namespaces in bridge pull",
			configure: func(t *testing.T) {
				t.Setenv("SYNC_MODE", modePull)
				t.Setenv("SOURCE_PROVIDER", sourceProviderBridge)
				t.Setenv("BRIDGE_BASE_URL", "http://bridge.example.com")
				t.Setenv("SOURCE_NAMESPACE", "app")
				t.Setenv("TARGET_NAMESPACE", "app")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setBaseRuntimeEnv(t)
			if tt.configure != nil {
				tt.configure(t)
			}

			_, _, err := loadRuntimeConfig()
			if tt.wantError == "" {
				if err != nil {
					t.Fatalf("loadRuntimeConfig() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("loadRuntimeConfig() error = %v, want error containing %q", err, tt.wantError)
			}
		})
	}
}

func setBaseRuntimeEnv(t *testing.T) {
	t.Helper()
	for name, value := range map[string]string{
		"SYNC_MODE":                modePush,
		"SOURCE_PROVIDER":          sourceProviderKubernetes,
		"PULL_NAMESPACE_ISOLATION": "false",
		"POD_NAMESPACE":            "",
		"SOURCE_NAMESPACE":         "",
		"TARGET_NAMESPACE":         "",
		"ALLOWED_SYNC_TARGETS":     "",
		"DEFAULT_DELETE_POLICY":    "delete",
		"BRIDGE_POLL_INTERVAL":     "15s",
		"BRIDGE_BASE_URL":          "",
		"BRIDGE_TRUST_ISSUERS":     "",
		"BRIDGE_ALLOWED_SUBJECTS":  "",
		"RESYNC_INTERVAL":          "",
		"HOST_KUBECONFIG":          "",
		"HOST_API_SERVER":          "",
		"LOG_RECONCILE_ACTIONS":    "false",
		"LOG_VERBOSE":              "false",
		"OIDC_PROXY_ENABLED":       "false",
	} {
		t.Setenv(name, value)
	}
}
