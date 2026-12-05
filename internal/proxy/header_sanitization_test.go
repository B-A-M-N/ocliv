package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/B-A-M-N/ocliv/internal/access"
)

func TestAuditSEC001_DynamicConnectionNominatedHeadersStripped(t *testing.T) {
	h := http.Header{}
	h.Add("Connection", "keep-alive, X-Custom-Hop, x-mixed-case")
	h.Add("Connection", "X-Second-Hop")
	h.Set("X-Custom-Hop", "secret")
	h.Set("X-Mixed-Case", "secret2")
	h.Set("X-Second-Hop", "secret3")
	h.Set("X-Ocliv-Verified-Subject", "spoofed")
	h.Set("Authorization", "Bearer app-token")
	h.Set("X-App-Header", "keep-me")

	out := SanitizeVisitorHeaders(h)
	for _, stripped := range []string{"Connection", "Keep-Alive", "X-Custom-Hop", "X-Mixed-Case", "X-Second-Hop", "X-Ocliv-Verified-Subject"} {
		if _, ok := out[stripped]; ok {
			t.Fatalf("expected header %q to be stripped, got %v", stripped, out)
		}
	}
	if out["Authorization"] != "Bearer app-token" {
		t.Fatalf("ordinary app Authorization header must be preserved, got %q", out["Authorization"])
	}
	if out["X-App-Header"] != "keep-me" {
		t.Fatalf("ordinary app header must be preserved, got %q", out["X-App-Header"])
	}

	// Response sanitization: dynamic Connection-nominated headers stripped, Set-Cookie preserved as separate lines.
	rh := http.Header{}
	rh.Add("Connection", "X-Resp-Hop")
	rh.Set("X-Resp-Hop", "drop")
	rh.Add("Set-Cookie", "app1=a; Path=/")
	rh.Add("Set-Cookie", access.CookieName+"=evil; Path=/")
	rh.Add("Set-Cookie", "app2=b; Path=/")
	sanitized := SanitizeResponseHeaders(rh)
	if _, ok := sanitized["X-Resp-Hop"]; ok {
		t.Fatal("Connection-nominated response header was not stripped")
	}
	pub := http.Header{}
	ResponseHeadersToPublic(pub, sanitized)
	cookies := pub.Values("Set-Cookie")
	if len(cookies) != 2 {
		t.Fatalf("expected 2 non-relay Set-Cookie headers, got %v", cookies)
	}
}

func TestAuditSEC002_WebSocketUpgradeExactTokenMatch(t *testing.T) {
	// Substring "notupgrade" must NOT match "upgrade".
	bad := httptest.NewRequest(http.MethodGet, "/ws", nil)
	bad.Header.Set("Upgrade", "websocket")
	bad.Header.Set("Connection", "keep-alive, notupgrade")
	if IsWebSocketUpgrade(bad) {
		t.Fatal("substring Connection: notupgrade must not be recognized as WebSocket upgrade")
	}

	// Legitimate multi-token Connection across multiple headers must match.
	good := httptest.NewRequest(http.MethodGet, "/ws", nil)
	good.Header.Add("Upgrade", "WebSocket")
	good.Header.Add("Connection", "keep-alive")
	good.Header.Add("Connection", "Upgrade")
	if !IsWebSocketUpgrade(good) {
		t.Fatal("valid multi-header WebSocket upgrade was rejected")
	}
}
