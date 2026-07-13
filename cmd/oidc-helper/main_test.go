package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStaticModeHandlers(t *testing.T) {
	a := &app{cfg: config{
		Mode:                 "static",
		EnvironmentBaseURL:   "https://environment.example.com/",
		StaticOIDCConfigJSON: `{"issuer":"https://issuer.example.com","jwks_uri":"https://placeholder.invalid"}`,
		StaticJWKSJSON:       `{"keys":[]}`,
	}}
	if err := a.init(); err != nil {
		t.Fatalf("init() error = %v", err)
	}

	oidcResponse := httptest.NewRecorder()
	a.handleOIDCConfig(oidcResponse, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if oidcResponse.Code != http.StatusOK {
		t.Fatalf("OIDC status = %d, want %d", oidcResponse.Code, http.StatusOK)
	}
	var oidcPayload map[string]any
	if err := json.Unmarshal(oidcResponse.Body.Bytes(), &oidcPayload); err != nil {
		t.Fatalf("decode OIDC response: %v", err)
	}
	if got := oidcPayload["jwks_uri"]; got != "https://environment.example.com/openid/v1/jwks" {
		t.Fatalf("jwks_uri = %v", got)
	}
	if got := oidcPayload["issuer"]; got != "https://issuer.example.com" {
		t.Fatalf("issuer = %v", got)
	}

	jwksResponse := httptest.NewRecorder()
	a.handleJWKS(jwksResponse, httptest.NewRequest(http.MethodGet, "/openid/v1/jwks", nil))
	if jwksResponse.Code != http.StatusOK {
		t.Fatalf("JWKS status = %d, want %d", jwksResponse.Code, http.StatusOK)
	}
	if !json.Valid(jwksResponse.Body.Bytes()) {
		t.Fatalf("JWKS response is not valid JSON: %q", jwksResponse.Body.String())
	}
}

func TestStaticModeRejectsInvalidJSON(t *testing.T) {
	a := &app{cfg: config{
		Mode:                 "static",
		StaticOIDCConfigJSON: `not-json`,
		StaticJWKSJSON:       `{"keys":[]}`,
	}}
	if err := a.init(); err == nil {
		t.Fatal("init() expected invalid OIDC JSON error")
	}
}
