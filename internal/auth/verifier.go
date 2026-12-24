package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Verifier struct {
	issuerMap       map[string][]string
	allowedSubjects map[string]struct{}
	parserOptions   []jwt.ParserOption
	keys            map[string]map[string]interface{}
	mu              sync.RWMutex
	refreshMu       sync.Mutex
	lastRefresh     map[string]refreshResult
}

// minRefreshInterval limits how often requests with an unknown key ID, which
// anyone can send, trigger calls to the issuer.
const minRefreshInterval = 10 * time.Second

type refreshResult struct {
	at  time.Time
	err error
}

type OpenIDConfig struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

type JWK struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

// NewVerifier returns a verifier for tokens of the given issuers. Empty
// allowedSubjects accepts any subject, an empty audience any audience.
func NewVerifier(issuerMappings []string, allowedSubjects map[string]struct{}, audience string) (*Verifier, error) {
	if len(issuerMappings) == 0 {
		return nil, errors.New("at least one issuer mapping is required")
	}

	issuerMap := make(map[string][]string, len(issuerMappings))
	for _, raw := range issuerMappings {
		issuer, discoveryURL, err := ParseIssuerMapping(raw)
		if err != nil {
			return nil, err
		}
		issuerMap[issuer] = append(issuerMap[issuer], discoveryURL)
	}

	parserOptions := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256", "ES256", "ES384", "ES512"}),
		jwt.WithExpirationRequired(),
	}
	if audience != "" {
		parserOptions = append(parserOptions, jwt.WithAudience(audience))
	}

	return &Verifier{
		parserOptions:   parserOptions,
		issuerMap:       issuerMap,
		allowedSubjects: allowedSubjects,
		keys:            map[string]map[string]interface{}{},
		lastRefresh:     map[string]refreshResult{},
	}, nil
}

func ParseIssuerMapping(raw string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("empty issuer mapping")
	}
	issuer := raw
	discoveryURL := raw
	mappingIndex := -1
	for _, marker := range []string{"=http://", "=https://"} {
		if index := strings.Index(raw, marker); index >= 0 && (mappingIndex < 0 || index < mappingIndex) {
			mappingIndex = index
		}
	}
	if mappingIndex >= 0 {
		issuer = strings.TrimSpace(raw[:mappingIndex])
		discoveryURL = strings.TrimSpace(raw[mappingIndex+1:])
	}
	if err := validateAbsoluteHTTPURL("issuer", issuer); err != nil {
		return "", "", fmt.Errorf("invalid issuer mapping %q: %w", raw, err)
	}
	if err := validateAbsoluteHTTPURL("discovery URL", discoveryURL); err != nil {
		return "", "", fmt.Errorf("invalid issuer mapping %q: %w", raw, err)
	}
	return issuer, discoveryURL, nil
}

func (v *Verifier) AuthenticateRequest(r *http.Request) (*jwt.RegisteredClaims, error) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return nil, errors.New("missing bearer token")
	}
	tokenString := strings.TrimSpace(header[len("Bearer "):])
	claims := &jwt.RegisteredClaims{}
	token, err := jwt.ParseWithClaims(
		tokenString,
		claims,
		v.keyFunc,
		v.parserOptions...,
	)
	if err != nil {
		return nil, err
	}
	if !token.Valid {
		return nil, errors.New("token is not valid")
	}
	if _, ok := v.issuerMap[claims.Issuer]; !ok {
		return nil, fmt.Errorf("untrusted issuer %q", claims.Issuer)
	}
	if len(v.allowedSubjects) > 0 {
		if _, ok := v.allowedSubjects[claims.Subject]; !ok {
			return nil, fmt.Errorf("subject %q is not allowed", claims.Subject)
		}
	}
	return claims, nil
}

func (v *Verifier) keyFunc(token *jwt.Token) (interface{}, error) {
	claims, ok := token.Claims.(*jwt.RegisteredClaims)
	if !ok {
		return nil, errors.New("unexpected claims type")
	}
	if _, trusted := v.issuerMap[claims.Issuer]; !trusted {
		return nil, fmt.Errorf("untrusted issuer %q", claims.Issuer)
	}
	kid, ok := token.Header["kid"].(string)
	if !ok || strings.TrimSpace(kid) == "" {
		return nil, errors.New("missing kid in token header")
	}
	if key := v.cachedKey(claims.Issuer, kid); key != nil {
		return key, nil
	}
	return v.fetchKey(claims.Issuer, kid)
}

func (v *Verifier) cachedKey(issuer, kid string) interface{} {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.keys[issuer][kid]
}

// fetchKey refreshes the issuer's keys, at most once per minRefreshInterval, and
// returns the requested one.
func (v *Verifier) fetchKey(issuer, kid string) (interface{}, error) {
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	// Another request may have refreshed while this one waited for the lock.
	if key := v.cachedKey(issuer, kid); key != nil {
		return key, nil
	}
	last, ok := v.lastRefresh[issuer]
	if !ok || time.Since(last.at) >= minRefreshInterval {
		err := v.refreshKeys(issuer)
		last = refreshResult{at: time.Now(), err: err}
		v.lastRefresh[issuer] = last
	}
	if last.err != nil {
		return nil, last.err
	}
	if key := v.cachedKey(issuer, kid); key != nil {
		return key, nil
	}
	return nil, fmt.Errorf("key not found for issuer %q kid %q", issuer, kid)
}

func (v *Verifier) refreshKeys(issuer string) error {
	discoveryURLs, ok := v.issuerMap[issuer]
	if !ok {
		return fmt.Errorf("unknown issuer %q", issuer)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	var allKeys []JWK
	var lastErr error
	for _, discoveryURL := range discoveryURLs {
		configURL := strings.TrimSuffix(discoveryURL, "/") + "/.well-known/openid-configuration"
		resp, err := client.Get(configURL)
		if err != nil {
			lastErr = err
			continue
		}
		var cfg OpenIDConfig
		if resp.StatusCode == http.StatusOK {
			err = json.NewDecoder(resp.Body).Decode(&cfg)
		} else {
			err = fmt.Errorf("discovery status %d", resp.StatusCode)
		}
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if strings.TrimSpace(cfg.Issuer) != issuer {
			lastErr = fmt.Errorf("issuer mismatch from discovery %q: expected %q got %q", discoveryURL, issuer, cfg.Issuer)
			continue
		}

		jwksResp, err := client.Get(cfg.JWKSURI)
		if err != nil {
			lastErr = err
			continue
		}
		var payload JWKS
		if jwksResp.StatusCode == http.StatusOK {
			err = json.NewDecoder(jwksResp.Body).Decode(&payload)
		} else {
			err = fmt.Errorf("jwks status %d", jwksResp.StatusCode)
		}
		jwksResp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		allKeys = append(allKeys, payload.Keys...)
	}
	if len(allKeys) == 0 {
		if lastErr == nil {
			lastErr = errors.New("no keys fetched")
		}
		return lastErr
	}

	parsedKeys := make(map[string]interface{}, len(allKeys))
	for _, item := range allKeys {
		if strings.TrimSpace(item.Kid) == "" {
			log.Printf("ignore JWK without kid for issuer %s", issuer)
			continue
		}
		pubKey, err := ParseJWK(item)
		if err != nil {
			log.Printf("ignore unsupported JWK %q for issuer %s: %v", item.Kid, issuer, err)
			continue
		}
		parsedKeys[item.Kid] = pubKey
	}
	if len(parsedKeys) == 0 {
		return fmt.Errorf("no supported keys fetched for issuer %q", issuer)
	}

	v.mu.Lock()
	v.keys[issuer] = parsedKeys
	v.mu.Unlock()
	return nil
}

func ParseJWK(item JWK) (interface{}, error) {
	switch item.Kty {
	case "RSA":
		return parseRSAPublicKey(item.N, item.E)
	case "EC":
		return parseECPublicKey(item.Crv, item.X, item.Y)
	default:
		return nil, fmt.Errorf("unsupported kty %q", item.Kty)
	}
}

func parseRSAPublicKey(nStr, eStr string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil {
		return nil, err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil {
		return nil, err
	}
	n := new(big.Int).SetBytes(nBytes)
	eInt := new(big.Int).SetBytes(eBytes)
	if n.Sign() <= 0 {
		return nil, errors.New("RSA modulus must be positive")
	}
	if !eInt.IsInt64() {
		return nil, errors.New("RSA exponent is too large")
	}
	e := eInt.Int64()
	maxInt := int64(^uint(0) >> 1)
	if e < 3 || e > maxInt || e%2 == 0 {
		return nil, fmt.Errorf("invalid RSA exponent %d", e)
	}
	return &rsa.PublicKey{N: n, E: int(e)}, nil
}

func parseECPublicKey(crv, xStr, yStr string) (*ecdsa.PublicKey, error) {
	var curve elliptic.Curve
	switch crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	case "P-521":
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("unsupported curve %q", crv)
	}

	xBytes, err := base64.RawURLEncoding.DecodeString(xStr)
	if err != nil {
		return nil, err
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(yStr)
	if err != nil {
		return nil, err
	}
	size := (curve.Params().BitSize + 7) / 8
	if len(xBytes) > size || len(yBytes) > size {
		return nil, errors.New("EC coordinates are too long for the selected curve")
	}
	// Uncompressed point: 0x04 || X || Y, each left-padded to the field size.
	point := make([]byte, 1+2*size)
	point[0] = 4
	copy(point[1+size-len(xBytes):], xBytes)
	copy(point[1+2*size-len(yBytes):], yBytes)
	return ecdsa.ParseUncompressedPublicKey(curve, point)
}

func validateAbsoluteHTTPURL(name, raw string) error {
	parsed, err := url.ParseRequestURI(raw)
	if err != nil {
		return fmt.Errorf("%s %q is not a valid URL: %w", name, raw, err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("%s %q must be an absolute HTTP(S) URL", name, raw)
	}
	return nil
}
