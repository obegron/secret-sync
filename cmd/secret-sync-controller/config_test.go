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
		"LOG_RECONCILE_ACTIONS":    "false",
		"LOG_VERBOSE":              "false",
		"OIDC_PROXY_ENABLED":       "false",
	} {
		t.Setenv(name, value)
	}
}
