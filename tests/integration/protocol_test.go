package integration

import (
	"io"
	"net/http"
	"testing"
)

// TestSetCookiePreserved: multiple Set-Cookie headers must arrive as
// separate cookie lines, not one merged line (E04/E09).
func TestSetCookiePreserved(t *testing.T) {
	app := startLocalApp(t)
	defer app.srv.Close()
	h := newHarness(t)
	defer h.db.Close()
	defer h.relaySrv.Close()
	h.startAgent(t, app.Port)
	cookie := redeem(t, h)

	resp := h.visitorReq(t, "GET", "/multicookie", nil, authedHeaders(cookie))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("multicookie: status=%d", resp.StatusCode)
	}
	var got []string
	for _, c := range resp.Cookies() {
		got = append(got, c.Name+"="+c.Value)
	}
	if len(got) != 2 {
		t.Fatalf("Set-Cookie lines lost: cookies=%q raw=%q", got, resp.Header.Values("Set-Cookie"))
	}
}

// TestNonWSUpgradeRejected: an Upgrade that is not a valid WebSocket
// handshake must fail closed, never downgrade to plain HTTP (E01/D11).
func TestNonWSUpgradeRejected(t *testing.T) {
	app := startLocalApp(t)
	defer app.srv.Close()
	h := newHarness(t)
	defer h.db.Close()
	defer h.relaySrv.Close()
	h.startAgent(t, app.Port)
	cookie := redeem(t, h)

	before := app.Hits()
	resp := h.visitorReq(t, "GET", "/", nil, map[string]string{
		"Cookie":     cookie,
		"Upgrade":    "h2c",
		"Connection": "Upgrade",
	})
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-WS upgrade: want 400 got %d", resp.StatusCode)
	}
	if got := app.Hits() - before; got != 0 {
		t.Fatalf("rejected upgrade reached local app %d times", got)
	}
}

// TestTrailersForwardedIntact verifies end-to-end response trailer forwarding
// (OCL-R13-005): declared trailer names are announced via Trailer before
// committing public headers, and final trailer values arrive intact after body EOF.
func TestTrailersForwardedIntact(t *testing.T) {
	app := startLocalApp(t)
	defer app.srv.Close()
	h := newHarness(t)
	defer h.db.Close()
	defer h.relaySrv.Close()
	h.startAgent(t, app.Port)
	cookie := redeem(t, h)

	resp := h.visitorReq(t, "GET", "/trailers", nil, authedHeaders(cookie))
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("trailered response: want 200 got %d body=%q", resp.StatusCode, body)
	}
	if string(body) != "partial-body" {
		t.Fatalf("trailered response body: want %q got %q", "partial-body", string(body))
	}
	if got := resp.Trailer.Get("X-Checksum"); got != "abc123" {
		t.Fatalf("trailered response X-Checksum trailer: want %q got %q (trailers=%v)", "abc123", got, resp.Trailer)
	}
}
