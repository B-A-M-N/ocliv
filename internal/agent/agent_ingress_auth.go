package agent

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/secfile"
)

const (
	// IngressAuthProtocolVersion is the canonical publisher-to-local-MCP HMAC
	// identity assertion format verified by Skybridge and local management MCPs.
	IngressAuthProtocolVersion = "ocliv-ingress-v2"

	HeaderVerifiedSubject = "X-Ocliv-Verified-Subject"
	HeaderVerifiedRoute   = "X-Ocliv-Verified-Route"
	HeaderVerifiedScopes  = "X-Ocliv-Verified-Scopes"
	HeaderIngressTS       = "X-Ocliv-Ingress-TS"
	HeaderIngressNonce    = "X-Ocliv-Ingress-Nonce"
	HeaderIngressSig      = "X-Ocliv-Ingress-Sig"
)

// LoadIngressSecretFromEnv loads the optional publisher-to-local-MCP HMAC
// signing secret from OCLIV_INGRESS_SECRET_FILE via secfile single-FD O_NOFOLLOW,
// regular-file, 0600, and owner-UID checks (SEC-002). Returns nil when unset.
func LoadIngressSecretFromEnv() ([]byte, error) {
	path := strings.TrimSpace(os.Getenv("OCLIV_INGRESS_SECRET_FILE"))
	if path == "" {
		return nil, nil
	}
	raw, err := secfile.ReadProtectedFile(path, 4096)
	if err != nil {
		return nil, fmt.Errorf("OCLIV_INGRESS_SECRET_FILE: %w", err)
	}
	sec := strings.TrimSpace(string(raw))
	if len(sec) < 16 {
		return nil, fmt.Errorf("OCLIV_INGRESS_SECRET_FILE must contain at least 16 bytes")
	}
	return []byte(sec), nil
}

// SignIngressAssertion computes the canonical ocliv-ingress-v2 HMAC-SHA256
// assertion bound to HTTP method, request path, destination host, route ID,
// authenticated principal, scopes, unix timestamp, and single-use nonce.
func SignIngressAssertion(secret []byte, method, reqPath, host, route, subject, scopes string, now time.Time, nonce string) (tsStr, nonceOut, sig string) {
	if nonce == "" {
		var buf [16]byte
		_, _ = rand.Read(buf[:])
		nonce = base64.RawURLEncoding.EncodeToString(buf[:])
	}
	tsStr = strconv.FormatInt(now.UTC().Unix(), 10)
	payload := strings.Join([]string{
		IngressAuthProtocolVersion,
		strings.ToUpper(method),
		reqPath,
		strings.ToLower(host),
		route,
		subject,
		scopes,
		tsStr,
		nonce,
	}, "\n")
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(payload))
	return tsStr, nonce, base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// StripIngressAssertionHeaders removes any spoofed ingress identity headers
// from an incoming forwarded request before the publisher evaluates authority.
func StripIngressAssertionHeaders(h http.Header) {
	h.Del(HeaderVerifiedSubject)
	h.Del(HeaderVerifiedRoute)
	h.Del(HeaderVerifiedScopes)
	h.Del(HeaderIngressTS)
	h.Del(HeaderIngressNonce)
	h.Del(HeaderIngressSig)
}

// normalizeIngressScopes filters scopes to the canonical local ingress scope
// vocabulary and fails closed to least-privilege "ocliv:read" when empty.
func normalizeIngressScopes(raw string) string {
	var hasRead, hasWrite bool
	for _, tok := range strings.Fields(raw) {
		switch tok {
		case "ocliv:write":
			hasWrite = true
			hasRead = true
		case "ocliv:read":
			hasRead = true
		}
	}
	if hasWrite {
		return "ocliv:read ocliv:write"
	}
	if hasRead {
		return "ocliv:read"
	}
	return "ocliv:read"
}

// AttachVerifiedIngressHeaders strips any spoofed ingress headers and, when a
// verified relay principal (X-Ocliv-Upstream-Sub) and route (X-Ocliv-Route)
// are present alongside a configured ingress secret, attaches a fresh
// ocliv-ingress-v2 HMAC-SHA256 assertion bound to the exact request context.
func AttachVerifiedIngressHeaders(req *http.Request, secret []byte, route, subject, scopes string, now time.Time) {
	StripIngressAssertionHeaders(req.Header)
	if len(secret) < 16 || subject == "" || route == "" {
		return
	}
	// Fail-closed least privilege (OCL-014.4): missing or non-management scopes
	// NEVER default to write authority.
	scopes = normalizeIngressScopes(scopes)
	reqPath := req.URL.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	tsStr, nonce, sig := SignIngressAssertion(secret, req.Method, reqPath, req.Host, route, subject, scopes, now, "")
	req.Header.Set(HeaderVerifiedSubject, subject)
	req.Header.Set(HeaderVerifiedRoute, route)
	req.Header.Set(HeaderVerifiedScopes, scopes)
	req.Header.Set(HeaderIngressTS, tsStr)
	req.Header.Set(HeaderIngressNonce, nonce)
	req.Header.Set(HeaderIngressSig, sig)
}
