package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestParseIssuerMapping(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantIss string
		wantURL string
		wantErr bool
	}{
		{
			name:    "simple mapping",
			input:   "https://issuer.example.com=https://discovery.example.com",
			wantIss: "https://issuer.example.com",
			wantURL: "https://discovery.example.com",
		},
		{
			name:    "same issuer and discovery",
			input:   "https://issuer.example.com",
			wantIss: "https://issuer.example.com",
			wantURL: "https://issuer.example.com",
		},
		{
			name:    "equals in discovery query",
			input:   "https://issuer.example.com=https://discovery.example.com/oidc?environment=prod",
			wantIss: "https://issuer.example.com",
			wantURL: "https://discovery.example.com/oidc?environment=prod",
		},
		{
			name:    "equals in unmapped issuer query",
			input:   "https://issuer.example.com/oidc?environment=prod",
			wantIss: "https://issuer.example.com/oidc?environment=prod",
			wantURL: "https://issuer.example.com/oidc?environment=prod",
		},
		{
			name:    "empty string",
			input:   "",
			wantErr: true,
		},
		{
			name:    "too many equals",
			input:   "a=b=c",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			iss, url, err := ParseIssuerMapping(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseIssuerMapping() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if iss != tt.wantIss {
				t.Fatalf("ParseIssuerMapping() issuer = %q, want %q", iss, tt.wantIss)
			}
			if url != tt.wantURL {
				t.Fatalf("ParseIssuerMapping() url = %q, want %q", url, tt.wantURL)
			}
		})
	}
}

func TestParseJWK_RSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}

	parsed, err := ParseJWK(jwkFromRSA("test-key", &key.PublicKey))
	if err != nil {
		t.Fatalf("ParseJWK() error = %v", err)
	}

	rsaKey, ok := parsed.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("ParseJWK() type = %T, want *rsa.PublicKey", parsed)
	}
	if rsaKey.E != 65537 {
		t.Fatalf("ParseJWK() exponent = %d, want 65537", rsaKey.E)
	}
	if rsaKey.N.Cmp(key.PublicKey.N) != 0 {
		t.Fatal("ParseJWK() modulus mismatch")
	}
}

func TestParseJWKRejectsInvalidRSAExponent(t *testing.T) {
	_, err := ParseJWK(JWK{
		Kty: "RSA",
		N:   base64.RawURLEncoding.EncodeToString(big.NewInt(17).Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(2).Bytes()),
	})
	if err == nil {
		t.Fatal("ParseJWK() expected invalid exponent error")
	}
}

func TestParseJWK_EC(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("Bytes() error = %v", err)
	}
	item := JWK{
		Kty: "EC",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(point[1:33]),
		Y:   base64.RawURLEncoding.EncodeToString(point[33:]),
	}
	parsed, err := ParseJWK(item)
	if err != nil {
		t.Fatalf("ParseJWK() error = %v", err)
	}
	if !key.PublicKey.Equal(parsed) {
		t.Fatal("ParseJWK() returned a different key")
	}

	item.Y = item.X
	if _, err := ParseJWK(item); err == nil {
		t.Fatal("ParseJWK() expected error for a point off the curve")
	}
	item.Y = base64.RawURLEncoding.EncodeToString(make([]byte, 33))
	if _, err := ParseJWK(item); err == nil {
		t.Fatal("ParseJWK() expected error for an oversized coordinate")
	}
}

func TestVerifierLimitsRefreshForUnknownKeys(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	const issuer = "https://issuer.example.com"
	var fetches atomic.Int32
	server := newIPv4TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/openid/v1/jwks" {
			fetches.Add(1)
			_ = json.NewEncoder(w).Encode(JWKS{Keys: []JWK{jwkFromRSA("known", &privateKey.PublicKey)}})
			return
		}
		_ = json.NewEncoder(w).Encode(OpenIDConfig{Issuer: issuer, JWKSURI: serverURL(t, r) + "/openid/v1/jwks"})
	}))
	defer server.Close()
	verifier, err := NewVerifier([]string{issuer + "=" + server.URL}, nil, "")
	if err != nil {
		t.Fatalf("NewVerifier() error = %v", err)
	}

	authenticate := func(kid string) error {
		req := httptest.NewRequest(http.MethodGet, "http://bridge.test/", nil)
		req.Header.Set("Authorization", "Bearer "+signedToken(t, privateKey, kid, issuer, "subject", time.Now().Add(time.Hour)))
		_, err := verifier.AuthenticateRequest(req)
		return err
	}
	for range 3 {
		if err := authenticate("unknown"); err == nil {
			t.Fatal("AuthenticateRequest() expected unknown key error")
		}
	}
	if err := authenticate("known"); err != nil {
		t.Fatalf("AuthenticateRequest() known key error = %v", err)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("JWKS fetches = %d, want 1", got)
	}
}

func TestVerifierAuthenticateRequest(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}

	const issuer = "https://issuer.example.com"
	const kid = "test-key"
	const subject = "system:serviceaccount:secret-sync-vcluster-system:secret-sync-controller"

	server := newIPv4TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(OpenIDConfig{
				Issuer:  issuer,
				JWKSURI: serverURL(t, r) + "/openid/v1/jwks",
			})
		case "/openid/v1/jwks":
			_ = json.NewEncoder(w).Encode(JWKS{
				Keys: []JWK{jwkFromRSA(kid, &privateKey.PublicKey)},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	verifier, err := NewVerifier([]string{issuer + "=" + server.URL}, map[string]struct{}{subject: {}}, "")
	if err != nil {
		t.Fatalf("NewVerifier() error = %v", err)
	}

	validToken := signedToken(t, privateKey, kid, issuer, subject, time.Now().Add(time.Hour))
	req := httptest.NewRequest(http.MethodGet, "http://bridge.test/bridge/v1/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+validToken)

	claims, err := verifier.AuthenticateRequest(req)
	if err != nil {
		t.Fatalf("AuthenticateRequest() error = %v", err)
	}
	if claims.Subject != subject {
		t.Fatalf("AuthenticateRequest() subject = %q, want %q", claims.Subject, subject)
	}

	t.Run("audience", func(t *testing.T) {
		for audience, want := range map[string]bool{"secret-sync": true, "https://kubernetes.default.svc": false} {
			verifier, err := NewVerifier([]string{issuer + "=" + server.URL}, map[string]struct{}{subject: {}}, "secret-sync")
			if err != nil {
				t.Fatalf("NewVerifier() error = %v", err)
			}
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
				Issuer:    issuer,
				Subject:   subject,
				Audience:  jwt.ClaimStrings{audience},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			})
			token.Header["kid"] = kid
			tokenString, err := token.SignedString(privateKey)
			if err != nil {
				t.Fatalf("SignedString() error = %v", err)
			}
			req := httptest.NewRequest(http.MethodGet, "http://bridge.test/bridge/v1/secrets", nil)
			req.Header.Set("Authorization", "Bearer "+tokenString)
			if _, err := verifier.AuthenticateRequest(req); (err == nil) != want {
				t.Fatalf("audience %q: error = %v, want accepted = %v", audience, err, want)
			}
		}
	})

	t.Run("wrong subject", func(t *testing.T) {
		badToken := signedToken(t, privateKey, kid, issuer, "system:serviceaccount:other:sa", time.Now().Add(time.Hour))
		req := httptest.NewRequest(http.MethodGet, "http://bridge.test/bridge/v1/secrets", nil)
		req.Header.Set("Authorization", "Bearer "+badToken)
		if _, err := verifier.AuthenticateRequest(req); err == nil {
			t.Fatal("AuthenticateRequest() expected subject rejection")
		}
	})

	t.Run("wrong issuer", func(t *testing.T) {
		badToken := signedToken(t, privateKey, kid, "https://wrong-issuer.example.com", subject, time.Now().Add(time.Hour))
		req := httptest.NewRequest(http.MethodGet, "http://bridge.test/bridge/v1/secrets", nil)
		req.Header.Set("Authorization", "Bearer "+badToken)
		if _, err := verifier.AuthenticateRequest(req); err == nil {
			t.Fatal("AuthenticateRequest() expected issuer rejection")
		}
	})

	t.Run("expired token", func(t *testing.T) {
		expiredToken := signedToken(t, privateKey, kid, issuer, subject, time.Now().Add(-time.Hour))
		req := httptest.NewRequest(http.MethodGet, "http://bridge.test/bridge/v1/secrets", nil)
		req.Header.Set("Authorization", "Bearer "+expiredToken)
		if _, err := verifier.AuthenticateRequest(req); err == nil {
			t.Fatal("AuthenticateRequest() expected expiration rejection")
		}
	})

	t.Run("missing expiration", func(t *testing.T) {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
			Issuer:   issuer,
			Subject:  subject,
			IssuedAt: jwt.NewNumericDate(time.Now().Add(-time.Minute)),
		})
		token.Header["kid"] = kid
		tokenString, err := token.SignedString(privateKey)
		if err != nil {
			t.Fatalf("SignedString() error = %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "http://bridge.test/bridge/v1/secrets", nil)
		req.Header.Set("Authorization", "Bearer "+tokenString)
		if _, err := verifier.AuthenticateRequest(req); err == nil {
			t.Fatal("AuthenticateRequest() expected missing expiration rejection")
		}
	})
}

func TestVerifierDiscoveryFailures(t *testing.T) {
	const issuer = "https://issuer.example.com"

	t.Run("issuer mismatch from discovery", func(t *testing.T) {
		server := newIPv4TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				_ = json.NewEncoder(w).Encode(OpenIDConfig{
					Issuer:  "https://wrong-issuer.example.com",
					JWKSURI: serverURL(t, r) + "/openid/v1/jwks",
				})
			case "/openid/v1/jwks":
				_ = json.NewEncoder(w).Encode(JWKS{})
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		verifier, err := NewVerifier([]string{issuer + "=" + server.URL}, nil, "")
		if err != nil {
			t.Fatalf("NewVerifier() error = %v", err)
		}

		err = verifier.refreshKeys(issuer)
		if err == nil {
			t.Fatal("refreshKeys() expected issuer mismatch error")
		}
	})

	t.Run("jwks status failure", func(t *testing.T) {
		server := newIPv4TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				_ = json.NewEncoder(w).Encode(OpenIDConfig{
					Issuer:  issuer,
					JWKSURI: serverURL(t, r) + "/openid/v1/jwks",
				})
			case "/openid/v1/jwks":
				http.Error(w, "nope", http.StatusBadGateway)
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		verifier, err := NewVerifier([]string{issuer + "=" + server.URL}, nil, "")
		if err != nil {
			t.Fatalf("NewVerifier() error = %v", err)
		}

		err = verifier.refreshKeys(issuer)
		if err == nil {
			t.Fatal("refreshKeys() expected jwks failure")
		}
	})
}

func signedToken(t *testing.T, privateKey *rsa.PrivateKey, kid, issuer, subject string, expiry time.Time) string {
	t.Helper()

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Issuer:    issuer,
		Subject:   subject,
		ExpiresAt: jwt.NewNumericDate(expiry),
		IssuedAt:  jwt.NewNumericDate(time.Now().Add(-time.Minute)),
	})
	token.Header["kid"] = kid

	tokenString, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatalf("SignedString() error = %v", err)
	}
	return tokenString
}

func jwkFromRSA(kid string, key *rsa.PublicKey) JWK {
	return JWK{
		Kid: kid,
		Kty: "RSA",
		N:   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
}

func serverURL(t *testing.T, r *http.Request) string {
	t.Helper()
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func newIPv4TestServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	server := &httptest.Server{
		Listener: listener,
		Config:   &http.Server{Handler: handler},
	}
	server.Start()
	return server
}
