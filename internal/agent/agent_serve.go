// Stream serving: each yamux stream maps to exactly one local upstream
// exchange against the fixed literal loopback destination (D06, D07).
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/limits"
	"github.com/B-A-M-N/ocliv/internal/protocol"
	"github.com/B-A-M-N/ocliv/internal/proxy"
)

func rand01() float64 { return rand.Float64() }

// resumeLeaseID returns the lease id for same-deployment resume, if any.
// The full deployment identity must match (relay, key, port, mode, name,
// public flag): any change requires a fresh lease, never a silent resume
// of the wrong tunnel (P1-7, P0-04).
func (rn *Runner) resumeLeaseID() string {
	if rn.Cfg.DataDir == "" {
		return ""
	}
	store, err := config.OpenLeaseStore(rn.Cfg.DataDir)
	if err != nil {
		return ""
	}
	rec, ok := store.FindResume(config.ResumeQuery{
		RelayURL: rn.Cfg.RelayURL, KeyID: rn.KeyID, Port: rn.Cfg.Port,
		AccessMode: rn.Cfg.AccessMode, Name: rn.Cfg.Name, Public: rn.Cfg.Public,
		IPv6: rn.Cfg.IPv6, TTLSeconds: rn.Cfg.TTLSeconds, UpstreamHost: rn.Cfg.UpstreamHost,
		ProbePath: rn.ProbePath, ProbeStatus: rn.ProbeStatus,
		Persistent: rn.Cfg.Persistent,
	})
	if !ok {
		return ""
	}
	return rec.LeaseID
}

// saveLease persists resumable lease state (no secrets inside). A
// persistence failure is returned, never swallowed: without a durable
// lease record the tunnel can neither resume nor be closed at shutdown,
// so the attach must fail loudly instead of running stranded. Each lease
// owns its record, so concurrent tunnels never overwrite each other.
func (rn *Runner) saveLease(att Attached) error {
	if rn.Cfg.DataDir == "" {
		return nil
	}
	store, err := config.OpenLeaseStore(rn.Cfg.DataDir)
	if err != nil {
		return err
	}
	// The record stores the invocation identity (Cfg), not the
	// relay-echoed mode: a plain `ocliv PORT` invocation carries
	// AccessMode "" while the relay reports "protected", and resume
	// must match the invocation shape to find its own lease.
	return store.Save(config.LeaseRecord{
		LeaseID: att.LeaseID, Hostname: att.Hostname, URL: att.URL,
		Port: rn.Cfg.Port, AccessMode: rn.Cfg.AccessMode, Public: rn.Cfg.Public,
		Name: rn.Cfg.Name, RelayURL: rn.Cfg.RelayURL, KeyID: rn.KeyID,
		Generation: att.Generation, IPv6: rn.Cfg.IPv6,
		TTLSeconds: rn.Cfg.TTLSeconds, UpstreamHost: rn.Cfg.UpstreamHost,
		ProbePath: rn.ProbePath, ProbeStatus: rn.ProbeStatus,
		Persistent: rn.Cfg.Persistent,
	})
}

// dropStaleLease removes one local lease record after the relay
// authoritatively denies its resume as expired (4410). The relay's
// denial is the status check, so no local expiry inference is trusted
// (F12); removal is idempotent and a failure simply leaves the record
// for the next attempt to re-evaluate. It is only ever called for the
// expired code path — revoked/closed records are never dropped here.
func (rn *Runner) dropStaleLease(leaseID string) {
	if rn.Cfg.DataDir == "" || leaseID == "" {
		return
	}
	store, err := config.OpenLeaseStore(rn.Cfg.DataDir)
	if err != nil {
		return
	}
	_ = store.Remove(leaseID)
}

// serve accepts streams until the session dies or ctx ends. Context
// cancellation closes the session so AcceptStream unblocks: without this,
// Ctrl+C could never stop a connected agent (F10 graceful drain relies on
// Run actually returning).
func (rn *Runner) serve(ctx context.Context, ys *yamux.Session, att Attached) error {
	// A session has its own cancellation lifetime. The runner's parent
	// context survives reconnects, so passing it to stream handlers would
	// leave upstream HTTP/SSE requests alive after this yamux session dies.
	sessionCtx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()
	watchDone := make(chan struct{})
	go func() {
		select {
		case <-ys.CloseChan():
			cancelSession()
		case <-sessionCtx.Done():
		case <-watchDone:
		}
	}()
	defer close(watchDone)
	// P1-6: the cancellation watcher lives exactly as long as this
	// session. AfterFunc disarms on serve return, so a naturally ended
	// session leaves no goroutine parked on the parent context until
	// the whole runner exits (previously one waiter per reconnect).
	stop := context.AfterFunc(ctx, func() { ys.Close() })
	defer stop()
	renewCtx, stopRenewals := context.WithCancel(sessionCtx)
	defer stopRenewals()
	renewalErr := make(chan error, 1)
	if rn.Cfg.TTLSeconds > 0 && rn.Cfg.RenewLease {
		go func() {
			if err := rn.renewalLoop(renewCtx, att, func() { _ = ys.Close() }); err != nil && ctx.Err() == nil {
				renewalErr <- err
				_ = ys.Close()
			}
		}()
	}
	for {
		stream, err := ys.AcceptStream()
		if err != nil {
			select {
			case renewErr := <-renewalErr:
				return renewErr
			default:
			}
			return err // session over; reconnect loop decides (F09)
		}
		go rn.handleStream(sessionCtx, stream, att)
	}
}

// handleStream serves one request/response exchange with bounded buffers.
func (rn *Runner) handleStream(ctx context.Context, stream net.Conn, att Attached) {
	defer stream.Close()
	// Closing the yamux session cancels ctx, but an outbound HTTP request may
	// currently be blocked reading its streaming request body from this
	// stream. Close the stream on cancellation as well so the body reader and
	// any WebSocket operation unblock immediately.
	stopClose := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stopClose()
	ftype, payload, err := protocol.ReadFrame(stream)
	if err != nil || ftype != protocol.FRequestHead {
		return
	}
	var head protocol.RequestHead
	if err := json.Unmarshal(payload, &head); err != nil {
		return
	}
	// The agent trusts neither lease mutation nor target override from the
	// stream: generation must match this session, and the dial destination
	// is always the configured literal loopback (D06, D07, F13).
	if head.LeaseID != att.LeaseID || head.Generation != att.Generation {
		raw, _ := protocol.MarshalJSON(protocol.Abort{Type: "abort", Code: "stale_generation"})
		_ = protocol.WriteFrame(stream, protocol.FAbort, raw)
		return
	}
	if head.UpgradeWS {
		rn.serveLocalWS(ctx, stream, head)
		return
	}
	rn.serveLocalHTTPWithCaps(ctx, stream, head, att.Capabilities)
}

// localClient returns the loopback-only HTTP client (D06). No proxy, no
// redirect following (D10), bounded timeouts. One client (and one
// Transport with its bounded idle pool) is shared across all streams of
// this runner: building a Transport per request leaked an idle-keep-alive
// goroutine pair plus a socket per exchange for the 90s default idle
// timeout, a steady-state bloat under stall/cancel churn (P2-1).
func (rn *Runner) localClient() *http.Client {
	if rn.HTTP != nil {
		return rn.HTTP
	}
	rn.mu.Lock()
	defer rn.mu.Unlock()
	if rn.httpShared != nil {
		return rn.httpShared
	}
	target := rn.Target
	rn.httpShared = &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				d := &net.Dialer{Timeout: limits.UpstreamTimeout}
				return dialLocalTarget(ctx, d, target)
			},
			Proxy:               nil,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     30 * time.Second,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: 0, // streaming: per-phase deadlines, no global kill (G04)
	}
	return rn.httpShared
}

// closeIdleLocalConns releases pooled keep-alive connections to the local
// service. Called when the runner stops reconnecting for good.
func (rn *Runner) closeIdleLocalConns() {
	rn.mu.Lock()
	defer rn.mu.Unlock()
	if rn.httpShared == nil {
		return
	}
	if tr, ok := rn.httpShared.Transport.(interface{ CloseIdleConnections() }); ok {
		tr.CloseIdleConnections()
	}
}

// upstreamHost returns the Host to present locally (D09).
func (rn *Runner) upstreamHost() string {
	if rn.Cfg.UpstreamHost != "" {
		return rn.Cfg.UpstreamHost
	}
	if rn.Cfg.IPv6 {
		return "[::1]:" + itoaPort(rn.Cfg.Port)
	}
	return "127.0.0.1:" + itoaPort(rn.Cfg.Port)
}

func itoaPort(p int) string {
	if p == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for p > 0 {
		i--
		buf[i] = byte('0' + p%10)
		p /= 10
	}
	return string(buf[i:])
}

// serveLocalHTTP forwards one HTTP exchange to the fixed loopback target with
// full modern transport capabilities enabled (used by direct unit tests).
func (rn *Runner) serveLocalHTTP(ctx context.Context, stream net.Conn, head protocol.RequestHead) {
	rn.serveLocalHTTPWithCaps(ctx, stream, head, []string{
		protocol.CapabilityEscapedPathV1,
		protocol.CapabilityMultiValueHeadersV1,
		protocol.CapabilityTrailersV1,
		protocol.CapabilityRequestTrailersV1,
	})
}

// serveLocalHTTPWithCaps forwards one HTTP exchange to the fixed loopback
// target while enforcing symmetrically negotiated transport capabilities on
// response frames (OCL-R14-007, OCL-R14-008).
func (rn *Runner) serveLocalHTTPWithCaps(ctx context.Context, stream net.Conn, head protocol.RequestHead, negotiatedCaps []string) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Exactly one reader ever consumes the stream (the streamReader below):
	// a second raw reader would steal frame bytes and corrupt multiplexing
	// (E04). Relay aborts surface as frame errors inside Read.
	sr := &streamReader{stream: stream}
	body := sr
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
	if head.RawQuery != "" {
		path += "?" + head.RawQuery
	}
	req, err := http.NewRequestWithContext(ctx, head.Method, "http://local"+path, body)
	if err != nil {
		_ = sendAgentAbort(stream, "bad_request", "invalid request")
		return
	}
	req.Host = rn.upstreamHost()
	addRequestHeader := func(k, v string) {
		if strings.EqualFold(k, "Cookie") {
			for _, c := range strings.Split(v, ";") {
				c = strings.TrimSpace(c)
				if c == "" {
					continue
				}
				parts := strings.SplitN(c, "=", 2)
				val := ""
				if len(parts) == 2 {
					val = parts[1]
				}
				req.AddCookie(&http.Cookie{Name: parts[0], Value: val})
			}
			return
		}
		req.Header.Add(k, v)
	}
	if len(head.HeaderFields) > 0 {
		for _, f := range head.HeaderFields {
			addRequestHeader(f.Name, f.Value)
		}
	} else {
		for k, v := range head.Headers {
			addRequestHeader(k, v)
		}
	}
	// OCL-R14-007: Preserve declared streaming request trailers without
	// buffering the request body. Go's http.Transport emits req.Trailer only
	// for chunked requests (ContentLength == -1) once req.Body returns io.EOF.
	if declaredReqTrailers := proxy.SanitizeDeclaredTrailerNames(head.DeclaredTrailers); len(declaredReqTrailers) > 0 {
		req.Trailer = make(http.Header, len(declaredReqTrailers))
		for _, tr := range declaredReqTrailers {
			req.Trailer[tr] = nil
		}
		req.ContentLength = -1
		sr.reqTrailer = req.Trailer
	} else if head.BodyKnown && head.BodyLen >= 0 {
		req.ContentLength = head.BodyLen
	}
	ingressSecret := rn.IngressSecret
	if len(ingressSecret) == 0 {
		if envSec, err := LoadIngressSecretFromEnv(); err == nil && len(envSec) >= 16 {
			ingressSecret = envSec
		}
	}
	verifiedRoute := head.VerifiedRoute
	verifiedSubject := head.VerifiedSubject
	verifiedScopes := strings.Join(head.VerifiedScopes, " ")
	if verifiedSubject == "" {
		// Rolling compatibility with older relays that only emit headers.
		verifiedRoute = head.Headers["X-Ocliv-Route"]
		verifiedSubject = head.Headers["X-Ocliv-Upstream-Sub"]
		verifiedScopes = ""
	}
	AttachVerifiedIngressHeaders(req, ingressSecret, verifiedRoute, verifiedSubject, verifiedScopes, time.Now())
	resp, err := rn.localClient().Do(req)
	if err != nil {
		_ = sendAgentAbort(stream, "upstream_dial", "local service unreachable")
		return
	}
	// No drain: the Transport owns body consumption from here, and it
	// keeps uploading in the background after an early response head.
	// A second reader here would race the Transport for frames and
	// corrupt framing (P0-06): the relay reads an early head
	// concurrently, so an in-flight upload never blocks the response.
	defer resp.Body.Close()
	// OCL-R14-008: Symmetric capability enforcement on the response path.
	// Emit HeaderFields and response trailer metadata ONLY when negotiated with
	// the relay; always populate legacy Headers map for rolling compatibility.
	sendMultiHeaders := hasCapability(negotiatedCaps, protocol.CapabilityMultiValueHeadersV1)
	sendRespTrailers := hasCapability(negotiatedCaps, protocol.CapabilityTrailersV1)
	var declaredTrailers []string
	if sendRespTrailers {
		declaredTrailers = proxy.DeclaredTrailerNames(resp.Trailer)
	}
	outFields := proxy.SanitizeResponseHeaderFields(resp.Header)
	outHeaders := proxy.FlattenHeaderFields(outFields, true)
	rh := protocol.ResponseHead{
		Type: "response_head", Proto: protocol.Version, RequestID: head.RequestID,
		Status: resp.StatusCode, Headers: outHeaders,
		DeclaredTrailers: declaredTrailers,
		BodyKnown:        resp.ContentLength >= 0, BodyLen: resp.ContentLength,
	}
	if sendMultiHeaders {
		rh.HeaderFields = outFields
	}
	raw, _ := protocol.MarshalJSON(rh)
	if err := protocol.WriteFrame(stream, protocol.FResponseHead, raw); err != nil {
		return
	}
	buf := make([]byte, 32*1024)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if werr := protocol.WriteFrame(stream, protocol.FResponseData, buf[:n]); werr != nil {
				return
			}
		}
		// Only a clean EOF completes the body. Any other read error means
		// the backend died mid-body: abort so the relay truncates loudly
		// instead of sending a normal end frame for partial bytes (P0-05).
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = sendAgentAbort(stream, "upstream_body", "local response body failed")
			return
		}
	}
	endFrame := protocol.EndFrame{
		Type:           "response_end",
		RequestIgnored: sr.closedByTransport.Load() && !sr.eofReached.Load(),
	}
	if sendRespTrailers {
		trailerFields := proxy.SanitizeTrailerFields(resp.Trailer)
		endFrame.TrailerFields = trailerFields
		endFrame.Trailers = proxy.FlattenHeaderFields(trailerFields, false)
	}
	endRaw, _ := protocol.MarshalJSON(endFrame)
	_ = protocol.WriteFrame(stream, protocol.FResponseEnd, endRaw)
}

// streamReader exposes the relay stream as the local request body: DATA
// frames until REQUEST_END (bounded by the relay's 64 MiB cap, E05).
// Any frame error (ABORT, CLOSE, transport failure) ends the body (E06).
type streamReader struct {
	stream            net.Conn
	buf               []byte
	done              bool
	reqTrailer        http.Header
	eofReached        atomic.Bool
	closedByTransport atomic.Bool
}

func (sr *streamReader) Close() error {
	sr.closedByTransport.Store(true)
	return nil
}

func (sr *streamReader) Read(p []byte) (int, error) {
	for len(sr.buf) == 0 {
		if sr.done {
			return 0, io.EOF
		}
		ft, data, err := protocol.ReadFrame(sr.stream)
		// Transport failures, aborts, and malformed frames are real errors,
		// never a clean end: the local app must see a truncated body as a
		// failure, not as a complete short request (P0-05). Only an
		// explicit REQUEST_END completes the body.
		if err != nil {
			return 0, fmt.Errorf("stream read failed: %w", err)
		}
		switch ft {
		case protocol.FRequestData:
			sr.buf = data
		case protocol.FRequestEnd:
			var end protocol.EndFrame
			_ = json.Unmarshal(data, &end)
			if sr.reqTrailer != nil && (len(end.TrailerFields) > 0 || len(end.Trailers) > 0) {
				proxy.ApplyRequestTrailersToUpstream(sr.reqTrailer, end.TrailerFields, end.Trailers)
			}
			sr.done = true
			sr.eofReached.Store(true)
			return 0, io.EOF
		case protocol.FAbort, protocol.FClose:
			return 0, fmt.Errorf("stream aborted by relay")
		default:
			return 0, fmt.Errorf("unexpected stream frame %d", ft)
		}
	}
	n := copy(p, sr.buf)
	sr.buf = sr.buf[n:]
	return n, nil
}

func sendAgentAbort(stream net.Conn, code, reason string) error {
	raw, _ := protocol.MarshalJSON(protocol.Abort{Type: "abort", Code: code, Reason: reason})
	return protocol.WriteFrame(stream, protocol.FAbort, raw)
}
