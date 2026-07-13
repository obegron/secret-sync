package auth

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBearerTokenFileClientReloadsRotatedToken(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("first-token\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(first token) error = %v", err)
	}

	client, err := NewBearerTokenFileClient(tokenFile, "", time.Second)
	if err != nil {
		t.Fatalf("NewBearerTokenFileClient() error = %v", err)
	}
	var authorizations []string
	client.Transport.(*bearerAuthTransport).underlying = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		authorizations = append(authorizations, r.Header.Get("Authorization"))
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    r,
		}, nil
	})
	request := func() {
		t.Helper()
		resp, err := client.Get("http://example.test")
		if err != nil {
			t.Fatalf("client.Get() error = %v", err)
		}
		_ = resp.Body.Close()
	}

	request()
	if got := authorizations[0]; got != "Bearer first-token" {
		t.Fatalf("first Authorization = %q", got)
	}

	if err := os.WriteFile(tokenFile, []byte("second-token\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(second token) error = %v", err)
	}
	request()
	if got := authorizations[1]; got != "Bearer second-token" {
		t.Fatalf("second Authorization = %q", got)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestBearerTokenClientsRejectEmptyTokens(t *testing.T) {
	if _, err := NewBearerTokenClient("  ", "", time.Second); err == nil {
		t.Fatal("NewBearerTokenClient() expected empty token error")
	}

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("\n"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if _, err := NewBearerTokenFileClient(tokenFile, "", time.Second); err == nil {
		t.Fatal("NewBearerTokenFileClient() expected empty token error")
	}
}
