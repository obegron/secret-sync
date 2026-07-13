package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

func NewBearerTokenFileClient(tokenFile, caFile string, timeout time.Duration) (*http.Client, error) {
	if _, err := readTokenFile(tokenFile); err != nil {
		return nil, err
	}
	return newBearerTokenClient(caFile, timeout, &bearerAuthTransport{tokenFile: tokenFile})
}

func NewBearerTokenClient(token, caFile string, timeout time.Duration) (*http.Client, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("bearer token is empty")
	}
	return newBearerTokenClient(caFile, timeout, &bearerAuthTransport{token: token})
}

func newBearerTokenClient(caFile string, timeout time.Duration, authTransport *bearerAuthTransport) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if strings.TrimSpace(caFile) != "" {
		caBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read ca file %q: %w", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBytes) {
			return nil, fmt.Errorf("append CA from %q failed", caFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool}
	}

	authTransport.underlying = transport
	return &http.Client{Timeout: timeout, Transport: authTransport}, nil
}

type bearerAuthTransport struct {
	token      string
	tokenFile  string
	underlying http.RoundTripper
}

func (t *bearerAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	token := t.token
	if t.tokenFile != "" {
		var err error
		token, err = readTokenFile(t.tokenFile)
		if err != nil {
			return nil, err
		}
	}
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", "Bearer "+token)
	return t.underlying.RoundTrip(clone)
}

func readTokenFile(tokenFile string) (string, error) {
	tokenBytes, err := os.ReadFile(tokenFile)
	if err != nil {
		return "", fmt.Errorf("read token file %q: %w", tokenFile, err)
	}
	token := strings.TrimSpace(string(tokenBytes))
	if token == "" {
		return "", fmt.Errorf("token file %q is empty", tokenFile)
	}
	return token, nil
}
