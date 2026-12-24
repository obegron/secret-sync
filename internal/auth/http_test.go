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

func TestBearerTokenClientRefusesCrossOriginRedirect(t *testing.T) {
	leaked := false
	other := newIPv4TestServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("Authorization") != ""
	}))
	defer other.Close()
	origin := newIPv4TestServer(t, http.RedirectHandler(other.URL, http.StatusFound))
	defer origin.Close()

	client, err := NewBearerTokenClient("token", "", time.Second)
	if err != nil {
		t.Fatalf("NewBearerTokenClient() error = %v", err)
	}
	resp, err := client.Get(origin.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("client.Get() expected redirect to be refused")
	}
	if leaked {
		t.Fatal("token was sent to another origin")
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
