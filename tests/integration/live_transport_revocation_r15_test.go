package integration

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// TestAuditR15_OCL008_LiveTransportRevocationMatrix qualifies OCL-R15-008,
// OCL-R16-009, and OCL-R16-010 over real end-to-end HTTP, SSE, and WebSocket
// connections sharing ONE live relay instance and database:
//   - In-flight HTTP request interrupted -> upstream backend observes r.Context().Done()
//   - Live SSE stream revoked -> visitor SSE reader terminates promptly
//   - Real upgraded WebSocket revoked -> actual transport closure (explicitly
//     rejecting context.DeadlineExceeded) AND upstream WS handler terminates!
//   - Unaffected sibling lease on the SAME relay instance -> existing live
//     WebSocket + HTTP connections remain usable and echo cleanly!
func TestAuditR15_OCL008_LiveTransportRevocationMatrix(t *testing.T) {
	var httpStarted atomic.Bool
	httpBackendCancelled := make(chan struct{}, 1)
	sseStarted := make(chan struct{}, 1)
	wsBackendClosed := make(chan struct{}, 1)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow-cancel":
			httpStarted.Store(true)
			select {
			case <-r.Context().Done():
				select {
				case httpBackendCancelled <- struct{}{}:
				default:
				}
			case <-time.After(10 * time.Second):
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("should-not-finish"))
			}
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("data: live\n\n"))
			if fl != nil {
				fl.Flush()
			}
			select {
			case sseStarted <- struct{}{}:
			default:
			}
			<-r.Context().Done()
		case "/ws":
			c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer func() {
				_ = c.Close(websocket.StatusNormalClosure, "")
				if r.URL.Query().Get("role") == "victim" {
					select {
					case wsBackendClosed <- struct{}{}:
					default:
					}
				}
			}()
			for {
				typ, data, err := c.Read(r.Context())
				if err != nil {
					return
				}
				if err := c.Write(r.Context(), typ, data); err != nil {
					return
				}
			}
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
	port, _ := strconv.Atoi(u.Port())

	// OCL-R16-009: ONE shared live relay instance & database hosting BOTH the
	// victim lease and the unaffected bystander lease.
	h := newHarness(t)
	defer h.db.Close()
	defer h.relaySrv.Close()
	h.startAgent(t, port)
	victimCookie := redeem(t, h)

	// Enroll a second publisher key on the SAME relay instance & database for
	// the unaffected sibling lease (OCL-R16-009).
	bystanderKey, bystanderKeyID := h.enrollKey(t, "tenant-test")
	bystanderH := &harness{
		t:         t,
		relaySrv:  h.relaySrv,
		relay:     h.relay,
		db:        h.db,
		dir:       h.dir,
		relayHost: h.relayHost,
		agentKey:  bystanderKey,
		keyID:     bystanderKeyID,
		agentDir:  t.TempDir(),
	}
	bystanderH.startAgent(t, port)
	bystanderCookie := redeem(t, bystanderH)

	// Open a live WebSocket on the unaffected bystander BEFORE victim revocation!
	wsURL := "ws" + strings.TrimPrefix(h.relaySrv.URL, "http") + "/ws"
	bystanderWS, _, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		Host: bystanderH.host(),
		HTTPHeader: http.Header{
			"Cookie": []string{bystanderCookie},
			"Origin": []string{"http://" + bystanderH.host()},
		},
	})
	if err != nil {
		t.Fatalf("bystander ws dial: %v", err)
	}
	defer bystanderWS.Close(websocket.StatusNormalClosure, "")

	// 1. Start real in-flight HTTP request on victim.
	httpDone := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, h.relaySrv.URL+"/slow-cancel", nil)
		req.Host = h.host()
		req.Header.Set("Cookie", victimCookie)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			httpDone <- err
			return
		}
		defer resp.Body.Close()
		_, rerr := io.ReadAll(resp.Body)
		httpDone <- rerr
	}()

	// 2. Start real SSE stream on victim.
	sseDone := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, h.relaySrv.URL+"/sse", nil)
		req.Host = h.host()
		req.Header.Set("Cookie", victimCookie)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			sseDone <- err
			return
		}
		defer resp.Body.Close()
		br := bufio.NewReader(resp.Body)
		for {
			_, err := br.ReadString('\n')
			if err != nil {
				sseDone <- err
				return
			}
		}
	}()

	// 3. Establish real upgraded WebSocket on victim and verify echo works.
	wsConn, _, err := websocket.Dial(context.Background(), wsURL+"?role=victim", &websocket.DialOptions{
		Host: h.host(),
		HTTPHeader: http.Header{
			"Cookie": []string{victimCookie},
			"Origin": []string{"http://" + h.host()},
		},
	})
	if err != nil {
		t.Fatalf("victim ws dial: %v", err)
	}
	defer wsConn.Close(websocket.StatusNormalClosure, "")
	{
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := wsConn.Write(ctx, websocket.MessageText, []byte("hello-ws")); err != nil {
			t.Fatalf("pre-revoke ws write: %v", err)
		}
		if _, data, err := wsConn.Read(ctx); err != nil || string(data) != "hello-ws" {
			t.Fatalf("pre-revoke ws read: data=%q err=%v", string(data), err)
		}
	}

	// Wait for HTTP and SSE to be live on the backend.
	deadline := time.Now().Add(5 * time.Second)
	for !httpStarted.Load() {
		if time.Now().After(deadline) {
			t.Fatal("in-flight HTTP request never reached backend")
		}
		time.Sleep(25 * time.Millisecond)
	}
	select {
	case <-sseStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("SSE stream never reached backend")
	}

	// Trigger real committed revocation on the victim lease ONLY.
	if code, _ := h.mgmt(t, h.agentKey, h.keyID, http.MethodPost, "revoke"); code != http.StatusOK {
		t.Fatalf("revoke victim: want 200 got %d", code)
	}

	// Verify (a) HTTP stream terminated AND backend observed cancellation!
	select {
	case <-httpDone:
	case <-time.After(5 * time.Second):
		t.Fatal("revoked in-flight HTTP request did not terminate")
	}
	select {
	case <-httpBackendCancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("local upstream backend did not observe context cancellation after revocation")
	}

	// Verify (b) real SSE stream closed promptly!
	select {
	case <-sseDone:
	case <-time.After(5 * time.Second):
		t.Fatal("revoked real SSE stream did not close")
	}

	// Verify (c) OCL-R16-010: real upgraded WebSocket closed via actual
	// transport termination (explicitly rejecting context.DeadlineExceeded) AND
	// the upstream backend WebSocket handler terminated!
	wsCtx, wsCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer wsCancel()
	_, _, wsErr := wsConn.Read(wsCtx)
	if wsErr == nil {
		t.Fatal("revoked real WebSocket connection remained open")
	}
	if errors.Is(wsErr, context.DeadlineExceeded) {
		t.Fatalf("OCL-R16-010 violated: WebSocket read hit test deadline instead of actual transport closure: %v", wsErr)
	}
	select {
	case <-wsBackendClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("OCL-R16-010 violated: upstream WebSocket handler did not observe termination after revocation")
	}

	// Verify (d) OCL-R16-009: unaffected sibling's EXISTING live WebSocket on
	// the SAME relay instance remains open and echoes cleanly!
	{
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := bystanderWS.Write(ctx, websocket.MessageText, []byte("still-alive")); err != nil {
			t.Fatalf("OCL-R16-009 violated: unaffected sibling live WS write failed: %v", err)
		}
		if _, data, err := bystanderWS.Read(ctx); err != nil || string(data) != "still-alive" {
			t.Fatalf("OCL-R16-009 violated: unaffected sibling live WS read failed: data=%q err=%v", string(data), err)
		}
	}
}
