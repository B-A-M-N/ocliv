// Package proxy translates between public HTTP semantics and tunnel
// streams. It owns header correctness: hop-by-hop stripping, spoofed
// forwarded-header rejection, relay-credential stripping, and explicit
// proxy metadata (D08, E07-E09). There is exactly one header policy.
package proxy

import (
	"net/http"
	"net/textproto"
	"sort"
	"strings"

	"github.com/B-A-M-N/ocliv/internal/access"
	"github.com/B-A-M-N/ocliv/internal/apperr"
	"github.com/B-A-M-N/ocliv/internal/protocol"
)

// HopByHop lists headers that must never cross the tunnel.
var HopByHop = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-authenticate": true,
	"proxy-authorization": true, "te": true, "trailer": true,
	"transfer-encoding": true, "upgrade": true,
}

// ValidMethods is the v1 method allowlist; CONNECT/TRACE are rejected.
var ValidMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true,
	http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true,
	http.MethodOptions: true,
}

// CheckRequestSyntax rejects ambiguous HTTP framing before any forwarding
// (E01): conflicting lengths, smuggling variants, malformed bytes, CONNECT,
// absolute-form abuse, unsupported upgrades.
func CheckRequestSyntax(r *http.Request) error {
	if r.Method == http.MethodConnect || r.Method == http.MethodTrace {
		return apperr.E(apperr.CodeBadRequest, "unsupported method", nil)
	}
	if !ValidMethods[r.Method] {
		return apperr.E(apperr.CodeBadRequest, "unsupported method", nil)
	}
	if r.RequestURI != "" && (strings.HasPrefix(r.RequestURI, "http://") || strings.HasPrefix(r.RequestURI, "https://")) {
		return apperr.E(apperr.CodeBadRequest, "absolute-form request URI rejected", nil)
	}
	// net/http already rejects malformed header bytes, bare CR/LF, unknown
	// Transfer-Encoding (501), and conflicting duplicate Content-Length at
	// parse time; here we enforce the semantic layer.
	//
	// NOTE: Go consumes Transfer-Encoding/Content-Length into r.TransferEncoding
	// and r.ContentLength before handlers run. When TE is present, chunked
	// wins deterministically and any CL is dropped by the parser; the relay
	// then forwards a single unambiguous byte stream (never re-framed), so
	// no second parser can disagree. See docs/PROTOCOL.md.
	if len(r.TransferEncoding) > 0 {
		if len(r.TransferEncoding) != 1 || !strings.EqualFold(r.TransferEncoding[0], "chunked") {
			return apperr.E(apperr.CodeBadRequest, "unsupported Transfer-Encoding", nil)
		}
		return nil
	}
	cls := r.Header.Values("Content-Length")
	if len(cls) > 1 {
		// Duplicate Content-Length with differing values is smuggling.
		for _, v := range cls[1:] {
			if v != cls[0] {
				return apperr.E(apperr.CodeBadRequest, "conflicting Content-Length values", nil)
			}
		}
	}
	if r.ContentLength < 0 && r.ContentLength != -1 && r.ContentLength != 0 {
		return apperr.E(apperr.CodeBadRequest, "invalid content length", nil)
	}
	return nil
}

// isHTTPToken reports whether s is a valid RFC 9110 HTTP token (tchar+).
func isHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

// connectionTokens extracts every valid lowercase HTTP header-name token
// nominated across all Connection header values (RFC 9110 §7.6.1).
func connectionTokens(values []string) map[string]bool {
	var tokens map[string]bool
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			tok := strings.ToLower(strings.TrimSpace(part))
			if tok == "" || !isHTTPToken(tok) {
				continue
			}
			if tokens == nil {
				tokens = map[string]bool{}
			}
			tokens[tok] = true
		}
	}
	return tokens
}

func isReservedVisitorHeader(ck string) bool {
	switch ck {
	case "forwarded", "x-forwarded-host", "x-forwarded-proto",
		"x-forwarded-for", "x-forwarded-port", "x-forwarded-server",
		"x-real-ip", strings.ToLower(access.HeaderName), "cookie",
		// Relay-generated upstream identity metadata. These names are
		// reserved: a visitor cannot supply them, and the managed
		// path injects its verified values AFTER this sanitizer runs.
		"x-ocliv-upstream-sub", "x-ocliv-route",
		"x-ocliv-verified-subject", "x-ocliv-verified-route", "x-ocliv-verified-scopes",
		"x-ocliv-ingress-ts", "x-ocliv-ingress-nonce", "x-ocliv-ingress-sig":
		return true
	default:
		return false
	}
}

// FlattenHeaderFields derives the legacy map[string]string representation from
// an already-sanitized canonical HeaderField slice so both representations are
// guaranteed to share one sanitation pipeline (OCL-R13-007).
func FlattenHeaderFields(fields []protocol.HeaderField, newlineSetCookie bool) map[string]string {
	out := map[string]string{}
	if len(fields) == 0 {
		return out
	}
	grouped := map[string][]string{}
	for _, f := range fields {
		canon := textproto.CanonicalMIMEHeaderKey(f.Name)
		grouped[canon] = append(grouped[canon], f.Value)
	}
	for k, vs := range grouped {
		if newlineSetCookie && strings.EqualFold(k, "set-cookie") {
			out[k] = strings.Join(vs, "\n")
			continue
		}
		out[k] = strings.Join(vs, ", ")
	}
	return out
}

// SanitizeVisitorHeaders strips hop-by-hop (both static and Connection-nominated),
// spoofed forwarded, and relay credential headers, returning the clean set to
// send to the agent (D08, E08, OCL-SEC-001, OCL-R13-007).
func SanitizeVisitorHeaders(h http.Header) map[string]string {
	return FlattenHeaderFields(SanitizeVisitorHeaderFields(h), false)
}

// SanitizeVisitorHeaderFields enforces the exact same visitor header policy as
// SanitizeVisitorHeaders while preserving repeated multi-value headers in
// deterministic order (OCL-TRANSPORT-002).
func SanitizeVisitorHeaderFields(h http.Header) []protocol.HeaderField {
	nominated := connectionTokens(h.Values("Connection"))
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []protocol.HeaderField
	for _, k := range keys {
		ck := strings.ToLower(k)
		if HopByHop[ck] || nominated[ck] || isReservedVisitorHeader(ck) {
			continue
		}
		canon := textproto.CanonicalMIMEHeaderKey(k)
		for _, v := range h[k] {
			out = append(out, protocol.HeaderField{Name: canon, Value: v})
		}
	}
	return out
}

// SanitizeResponseHeaders strips hop-by-hop and Connection-nominated headers
// from an upstream HTTP response before framing it back to the relay, preserving
// Set-Cookie as newline-separated distinct values (OCL-SEC-001 / SEC-007 / OCL-R13-007).
func SanitizeResponseHeaders(h http.Header) map[string]string {
	return FlattenHeaderFields(SanitizeResponseHeaderFields(h), true)
}

// isForbiddenTrailerName rejects framing, hop-by-hop, routing, credential, and
// relay-reserved headers from ever being introduced via HTTP trailers (OCL-R13-005).
func isForbiddenTrailerName(ck string) bool {
	if HopByHop[ck] || isReservedVisitorHeader(ck) {
		return true
	}
	switch ck {
	case "host", "content-length", "content-type", "content-encoding", "content-range",
		"authorization", "www-authenticate", "set-cookie", "cache-control",
		"expect", "max-forwards", "range", "if-match", "if-none-match",
		"if-modified-since", "if-unmodified-since", "if-range":
		return true
	}
	return strings.HasPrefix(ck, "x-ocliv-")
}

// DeclaredTrailerNames returns the sorted, sanitized list of trailer names
// announced on an upstream HTTP response before body streaming completes.
func DeclaredTrailerNames(trailers http.Header) []string {
	if len(trailers) == 0 {
		return nil
	}
	keys := make([]string, 0, len(trailers))
	for k := range trailers {
		keys = append(keys, k)
	}
	return SanitizeDeclaredTrailerNames(keys)
}

// SanitizeDeclaredTrailerNames validates, deduplicates, and canonicalizes a
// slice of declared HTTP trailer header names (OCL-R14-007).
func SanitizeDeclaredTrailerNames(names []string) []string {
	if len(names) == 0 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, raw := range names {
		for _, tok := range strings.Split(raw, ",") {
			k := strings.TrimSpace(tok)
			ck := strings.ToLower(k)
			if ck == "" || !isHTTPToken(ck) || isForbiddenTrailerName(ck) {
				continue
			}
			canon := textproto.CanonicalMIMEHeaderKey(k)
			if !seen[canon] {
				seen[canon] = true
				out = append(out, canon)
			}
		}
	}
	sort.Strings(out)
	return out
}

// DeclaredRequestTrailerNames extracts and sanitizes declared visitor request
// trailer names from both r.Trailer keys and r.Header "Trailer" values
// (OCL-R14-007).
func DeclaredRequestTrailerNames(header, trailer http.Header) []string {
	var raw []string
	for k := range trailer {
		raw = append(raw, k)
	}
	for _, v := range header.Values("Trailer") {
		raw = append(raw, v)
	}
	return SanitizeDeclaredTrailerNames(raw)
}

// ApplyRequestTrailersToUpstream populates an outbound upstream http.Request's
// Trailer map with sanitized trailer values before request-body EOF, preserving
// repeated trailer values (OCL-R14-007).
func ApplyRequestTrailersToUpstream(dst http.Header, fields []protocol.HeaderField, fallback map[string]string) {
	if dst == nil {
		return
	}
	ApplyResponseTrailersToPublic(dst, fields, fallback)
}

// SanitizeTrailerFields returns ordered, sanitized trailer fields for EndFrame.
func SanitizeTrailerFields(trailers http.Header) []protocol.HeaderField {
	if len(trailers) == 0 {
		return nil
	}
	keys := make([]string, 0, len(trailers))
	for k := range trailers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []protocol.HeaderField
	for _, k := range keys {
		ck := strings.ToLower(strings.TrimSpace(k))
		if !isHTTPToken(ck) || isForbiddenTrailerName(ck) {
			continue
		}
		canon := textproto.CanonicalMIMEHeaderKey(k)
		for _, v := range trailers[k] {
			out = append(out, protocol.HeaderField{Name: canon, Value: v})
		}
	}
	return out
}

// ApplyResponseTrailersToPublic writes sanitized final trailer values onto the
// public HTTP response header map after body completion (OCL-R13-005).
func ApplyResponseTrailersToPublic(w http.Header, fields []protocol.HeaderField, fallback map[string]string) {
	if len(fields) > 0 {
		for _, f := range fields {
			ck := strings.ToLower(strings.TrimSpace(f.Name))
			if !isHTTPToken(ck) || isForbiddenTrailerName(ck) {
				continue
			}
			w.Add(textproto.CanonicalMIMEHeaderKey(f.Name), f.Value)
		}
		return
	}
	for k, v := range fallback {
		ck := strings.ToLower(strings.TrimSpace(k))
		if !isHTTPToken(ck) || isForbiddenTrailerName(ck) {
			continue
		}
		w.Set(textproto.CanonicalMIMEHeaderKey(k), v)
	}
}

// SanitizeResponseHeaderFields enforces the exact same response header policy
// as SanitizeResponseHeaders while preserving repeated multi-value headers
// (including Set-Cookie, Link, Cache-Control, etc.) without lossy joining.
func SanitizeResponseHeaderFields(h http.Header) []protocol.HeaderField {
	nominated := connectionTokens(h.Values("Connection"))
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []protocol.HeaderField
	for _, k := range keys {
		ck := strings.ToLower(k)
		if HopByHop[ck] || nominated[ck] {
			continue
		}
		canon := textproto.CanonicalMIMEHeaderKey(k)
		for _, v := range h[k] {
			out = append(out, protocol.HeaderField{Name: canon, Value: v})
		}
	}
	return out
}

// AppCookies forwards application cookies untouched while dropping the
// reserved relay cookie (E07, C11). Normalization is deliberately minimal:
// cookies are parsed into name/value pairs and re-emitted, preserving all
// application cookies byte-for-byte apart from surrounding whitespace, so
// upstream session semantics never change. Only the relay-owned cookie is
// removed; nothing is ever added.
func AppCookies(r *http.Request) string {
	var kept []string
	for _, c := range r.Cookies() {
		if c.Name == access.CookieName {
			continue
		}
		kept = append(kept, c.Name+"="+c.Value)
	}
	return strings.Join(kept, "; ")
}

// ResponseHeadersToPublic converts agent response headers to the public
// writer, dropping hop-by-hop, Connection-nominated, relay-reserved names,
// and malicious Set-Cookie attempts for relay cookie names (C11, OCL-SEC-001).
func ResponseHeadersToPublic(w http.Header, agentHeaders map[string]string) {
	var connVals []string
	for k, v := range agentHeaders {
		if strings.EqualFold(k, "connection") {
			connVals = append(connVals, v)
		}
	}
	nominated := connectionTokens(connVals)
	for k, v := range agentHeaders {
		ck := strings.ToLower(k)
		if HopByHop[ck] || nominated[ck] {
			continue
		}
		if ck == "set-cookie" {
			// Split conservatively: drop any cookie setting the relay name.
			parts := strings.Split(v, "\n")
			var kept []string
			for _, p := range parts {
				if strings.TrimSpace(p) == "" {
					continue
				}
				name := strings.TrimSpace(strings.SplitN(p, "=", 2)[0])
				if strings.EqualFold(name, access.CookieName) {
					continue
				}
				kept = append(kept, p)
			}
			for _, p := range kept {
				w.Add("Set-Cookie", p)
			}
			continue
		}
		w.Set(textproto.CanonicalMIMEHeaderKey(k), v)
	}
}

// ResponseHeaderFieldsToPublic writes ordered multi-value response headers to
// the public writer while enforcing hop-by-hop, Connection-nominated, and
// relay-cookie protections. Falls back to ResponseHeadersToPublic for older
// publishers that only populate ResponseHead.Headers (OCL-TRANSPORT-002).
func ResponseHeaderFieldsToPublic(w http.Header, fields []protocol.HeaderField, fallback map[string]string) {
	if len(fields) == 0 {
		ResponseHeadersToPublic(w, fallback)
		return
	}
	var connVals []string
	for _, f := range fields {
		if strings.EqualFold(f.Name, "connection") {
			connVals = append(connVals, f.Value)
		}
	}
	nominated := connectionTokens(connVals)
	for _, f := range fields {
		ck := strings.ToLower(f.Name)
		if HopByHop[ck] || nominated[ck] {
			continue
		}
		if ck == "set-cookie" {
			if strings.TrimSpace(f.Value) == "" {
				continue
			}
			name := strings.TrimSpace(strings.SplitN(f.Value, "=", 2)[0])
			if strings.EqualFold(name, access.CookieName) {
				continue
			}
			w.Add("Set-Cookie", f.Value)
			continue
		}
		w.Add(textproto.CanonicalMIMEHeaderKey(f.Name), f.Value)
	}
}

// IsWebSocketUpgrade reports a valid WS handshake request shape using exact
// case-insensitive HTTP token matching (OCL-SEC-002).
func IsWebSocketUpgrade(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	upgradeTokens := connectionTokens(r.Header.Values("Upgrade"))
	if !upgradeTokens["websocket"] {
		return false
	}
	connTokens := connectionTokens(r.Header.Values("Connection"))
	return connTokens["upgrade"]
}

// CheckUpgradeSyntax rejects ambiguous upgrade negotiations before any
// forwarding. A non-empty Upgrade that is not a valid WebSocket handshake
// fails closed: anything else would silently downgrade an upgrade
// negotiation to plain HTTP, misdelivering protocol bytes to the local
// app (E01, D11).
func CheckUpgradeSyntax(r *http.Request) error {
	if r.Header.Get("Upgrade") != "" && !IsWebSocketUpgrade(r) {
		return apperr.E(apperr.CodeBadRequest, "unsupported upgrade", nil)
	}
	return nil
}
