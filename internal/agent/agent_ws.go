// Local WebSocket upgrade and signed management calls (agent side).
package agent

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/limits"
	"github.com/B-A-M-N/ocliv/internal/protocol"
)

// isSafeRequestTarget rejects control characters, CR/LF, and whitespace in
// HTTP/1.1 request-target path/query components (OCL-R13-006).
func isSafeRequestTarget(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// serveLocalWS performs the local HTTP/1.1 upgrade against the fixed
// loopback target, then bridges bytes both directions. Only after the
// upstream returns a valid 101 with a matching accept does the agent
// confirm the upgrade to the relay (E10).
func (rn *Runner) serveLocalWS(ctx context.Context, stream net.Conn, head protocol.RequestHead) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	dialer := &net.Dialer{Timeout: limits.UpstreamTimeout}
	local, err := dialLocalTarget(ctx, dialer, rn.Target)
	if err != nil {
		_ = sendAgentAbort(stream, "upstream_dial", "local websocket unreachable")
		return
	}
	defer local.Close()
	_ = local.SetDeadline(time.Now().Add(limits.FirstByteTimeout))
	// Replay the visitor handshake verbatim against local (headers already
	// sanitized by the relay; key/version preserved for accept fidelity).
	path := head.RawPath
	if path == "" {
		path = head.Path
	}
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if !isSafeRequestTarget(path) || !isSafeRequestTarget(head.RawQuery) {
		_ = sendAgentAbort(stream, "bad_request", "invalid websocket request target")
		return
	}
	if head.RawQuery != "" {
		path += "?" + head.RawQuery
	}
	var sb strings.Builder
	sb.WriteString(head.Method + " " + path + " HTTP/1.1\r\n")
	sb.WriteString("Host: " + rn.upstreamHost() + "\r\n")
	// The relay strips hop-by-hop framing (Upgrade/Connection) from the
	// forwarded headers; the agent re-asserts exactly one valid upgrade pair
	// for the local handshake. No other upgrade token is ever sent (D11).
	sb.WriteString("Upgrade: websocket\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	seenCritical := map[string]bool{}
	writeWSHeader := func(k, v string) bool {
		if strings.ContainsAny(k, "\r\n") || strings.ContainsAny(v, "\r\n") {
			return false
		}
		lk := strings.ToLower(k)
		if lk == "host" || lk == "content-length" {
			return true
		}
		if !isWSForwardable(lk) {
			return true
		}
		// Reject duplicate critical WebSocket handshake fields (OCL-R13-006).
		if lk == "sec-websocket-key" || lk == "sec-websocket-version" {
			if seenCritical[lk] {
				return false
			}
			seenCritical[lk] = true
		}
		sb.WriteString(k + ": " + v + "\r\n")
		return true
	}
	if len(head.HeaderFields) > 0 {
		for _, f := range head.HeaderFields {
			if !writeWSHeader(f.Name, f.Value) {
				_ = sendAgentAbort(stream, "bad_request", "invalid or duplicate websocket handshake header")
				return
			}
		}
	} else {
		for k, v := range head.Headers {
			if !writeWSHeader(k, v) {
				_ = sendAgentAbort(stream, "bad_request", "invalid or duplicate websocket handshake header")
				return
			}
		}
	}
	sb.WriteString("\r\n")
	if _, err := io.WriteString(local, sb.String()); err != nil {
		_ = sendAgentAbort(stream, "upstream_dial", "local write failed")
		return
	}
	br := bufio.NewReader(local)
	resp, err := http.ReadResponse(br, &http.Request{Method: head.Method})
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		_ = sendAgentAbort(stream, "upstream_dial", "local upgrade refused")
		return
	}
	accept := resp.Header.Get("Sec-WebSocket-Accept")
	sub := resp.Header.Get("Sec-WebSocket-Protocol")
	_ = local.SetDeadline(time.Time{})
	ua := protocol.UpgradeAccept{Type: "upgrade_accept", Accept: accept}
	if sub != "" {
		ua.Headers = map[string]string{"Sec-WebSocket-Protocol": sub}
	}
	raw, _ := protocol.MarshalJSON(ua)
	if err := protocol.WriteFrame(stream, protocol.FUpgradeAccept, raw); err != nil {
		return
	}
	// Bidirectional bridge: local raw <-> framed stream bytes. Reads go
	// through the handshake's buffered reader: ReadResponse may have
	// buffered post-101 bytes ahead, and reading the raw conn would lose
	// them (P1-10).
	go func() {
		defer cancel()
		buf := make([]byte, 32*1024)
		for {
			n, err := br.Read(buf)
			if n > 0 {
				if werr := protocol.WriteFrame(stream, protocol.FUpgradeBytes, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				_ = protocol.WriteFrame(stream, protocol.FClose, []byte(`{"type":"close"}`))
				return
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		ft, data, err := protocol.ReadFrame(stream)
		if err != nil {
			return
		}
		switch ft {
		case protocol.FUpgradeBytes:
			_ = local.SetWriteDeadline(time.Now().Add(limits.WSIdleTimeout))
			// Raw post-upgrade bytes bypass framing: a short write
			// must be completed, not truncated (P1-10).
			if err := protocol.WriteFull(local, data); err != nil {
				return
			}
		case protocol.FClose, protocol.FAbort:
			return
		default:
			return
		}
	}
}

// isWSForwardable allows handshake headers needed locally; everything else
// was already stripped by the relay.
func isWSForwardable(lk string) bool {
	switch lk {
	case "upgrade", "connection", "sec-websocket-key", "sec-websocket-version",
		"sec-websocket-protocol", "sec-websocket-extensions", "origin", "cookie",
		"user-agent", "accept-language":
		return true
	}
	return false
}

// MgmtNonce mints a one-time identifier for a management mutation.
// The relay consumes each nonce once, so a captured request cannot replay
// within the clock-skew window even when the timestamp is unchanged (P1-07).
func MgmtNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b[:]), nil
}

// MgmtMessage builds the canonical v1 signed bytes for bodyless agent
// management requests.
func MgmtMessage(keyID, method, path string, ts time.Time, nonce string) []byte {
	return []byte(fmt.Sprintf("ocliv-mgmt-v1\n%s\n%s\n%s\n%d\n%s", keyID, method, path, ts.Unix(), nonce))
}

// MgmtBodySHA256 returns the lowercase hex SHA-256 digest of a management
// request body (empty body hashes to the standard SHA-256 of "").
func MgmtBodySHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// MgmtMessageV2 builds the canonical v2 signed bytes binding the request
// body's SHA-256 digest into the Ed25519 management signature (P0-4).
func MgmtMessageV2(keyID, method, path string, ts time.Time, nonce, bodySHA256Hex string) []byte {
	return []byte(fmt.Sprintf("ocliv-mgmt-v2\n%s\n%s\n%s\n%d\n%s\n%s", keyID, method, path, ts.Unix(), nonce, bodySHA256Hex))
}

// KeyRotationProofMessage builds the canonical proof-of-possession message
// signed by the replacement private key during key rotation (P0-4).
func KeyRotationProofMessage(oldKeyID, newKeyID, nonce string) []byte {
	return []byte(fmt.Sprintf("ocliv-key-rotation-v1\n%s\n%s\n%s", oldKeyID, newKeyID, nonce))
}

// SignMgmt signs an agent management request with a caller-provided nonce.
func (rn *Runner) SignMgmt(method, path string, ts time.Time, nonce string) []byte {
	return ed25519.Sign(rn.Key.Private(), MgmtMessage(rn.KeyID, method, path, ts, nonce))
}
