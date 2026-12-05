package agent

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/B-A-M-N/ocliv/internal/protocol"
)

func TestServeLocalHTTPPreservesEscapedPathAndMultiValueHeaders(t *testing.T) {
	var gotEscapedPath string
	var gotRawQuery string
	var gotMulti []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEscapedPath = r.URL.EscapedPath()
		gotRawQuery = r.URL.RawQuery
		gotMulti = append([]string(nil), r.Header.Values("X-Repeat")...)
		w.Header().Add("X-Resp-Repeat", "one")
		w.Header().Add("X-Resp-Repeat", "two")
		w.Header().Add("Set-Cookie", "c1=v1; Path=/")
		w.Header().Add("Set-Cookie", "c2=v2; Path=/")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()

	rn := &Runner{Target: backend.Listener.Addr().String()}
	relaySide, agentSide := net.Pipe()
	defer relaySide.Close()
	defer agentSide.Close()

	head := protocol.RequestHead{
		Type:      "request_head",
		Proto:     protocol.Version,
		RequestID: "req-escaped-1",
		Method:    http.MethodGet,
		Path:      "/items/a/b",
		RawPath:   "/items/a%2Fb",
		RawQuery:  "k=v%201",
		Headers:   map[string]string{"X-Repeat": "first, second"},
		HeaderFields: []protocol.HeaderField{
			{Name: "X-Repeat", Value: "first"},
			{Name: "X-Repeat", Value: "second"},
		},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		rn.serveLocalHTTP(context.Background(), agentSide, head)
	}()

	// Send request_end asynchronously (matching the relay's runUpload goroutine)
	// so net.Pipe never deadlocks when the local GET ignores the request body.
	go func() {
		endRaw, _ := protocol.MarshalJSON(protocol.EndFrame{Type: "request_end"})
		_ = protocol.WriteFrame(relaySide, protocol.FRequestEnd, endRaw)
	}()

	ftype, payload, err := protocol.ReadFrame(relaySide)
	if err != nil {
		t.Fatalf("read response head: %v", err)
	}
	if ftype != protocol.FResponseHead {
		t.Fatalf("expected FResponseHead, got 0x%02x (%s)", ftype, string(payload))
	}
	var rh protocol.ResponseHead
	if err := json.Unmarshal(payload, &rh); err != nil {
		t.Fatal(err)
	}
	// Drain body + end frame.
	for {
		ft, _, rerr := protocol.ReadFrame(relaySide)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if ft == protocol.FResponseEnd {
			break
		}
	}
	<-done

	if gotEscapedPath != "/items/a%2Fb" {
		t.Fatalf("backend EscapedPath = %q, want /items/a%%2Fb", gotEscapedPath)
	}
	if gotRawQuery != "k=v%201" {
		t.Fatalf("backend RawQuery = %q, want k=v%%201", gotRawQuery)
	}
	if !reflect.DeepEqual(gotMulti, []string{"first", "second"}) {
		t.Fatalf("backend X-Repeat = %#v, want [first second]", gotMulti)
	}
	var respRepeat []string
	var respCookies []string
	for _, f := range rh.HeaderFields {
		if f.Name == "X-Resp-Repeat" {
			respRepeat = append(respRepeat, f.Value)
		}
		if f.Name == "Set-Cookie" {
			respCookies = append(respCookies, f.Value)
		}
	}
	if !reflect.DeepEqual(respRepeat, []string{"one", "two"}) {
		t.Fatalf("response HeaderFields X-Resp-Repeat = %#v, want [one two]", respRepeat)
	}
	if !reflect.DeepEqual(respCookies, []string{"c1=v1; Path=/", "c2=v2; Path=/"}) {
		t.Fatalf("response HeaderFields Set-Cookie = %#v", respCookies)
	}
}

func TestServeLocalHTTPForwardsResponseTrailersAndStripsForbidden(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Trailer", "X-Stream-Checksum")
		w.Header().Add("Trailer", "X-Stream-Tag")
		w.Header().Add("Trailer", "Set-Cookie")
		w.Header().Add("Trailer", "X-Ocliv-Verified-Scopes")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "stream-body")
		w.Header().Add("X-Stream-Checksum", "sha256:abc123")
		w.Header().Add("X-Stream-Tag", "t1")
		w.Header().Add("X-Stream-Tag", "t2")
		w.Header().Set("Set-Cookie", "forged=1")
		w.Header().Set("X-Ocliv-Verified-Scopes", "ocliv:write")
	}))
	defer backend.Close()

	rn := &Runner{Target: backend.Listener.Addr().String()}
	relaySide, agentSide := net.Pipe()
	defer relaySide.Close()
	defer agentSide.Close()

	head := protocol.RequestHead{
		Type:      "request_head",
		Proto:     protocol.Version,
		RequestID: "req-trailers-1",
		Method:    http.MethodGet,
		Path:      "/stream",
		RawPath:   "/stream",
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		rn.serveLocalHTTP(context.Background(), agentSide, head)
	}()
	go func() {
		endRaw, _ := protocol.MarshalJSON(protocol.EndFrame{Type: "request_end"})
		_ = protocol.WriteFrame(relaySide, protocol.FRequestEnd, endRaw)
	}()

	ftype, payload, err := protocol.ReadFrame(relaySide)
	if err != nil || ftype != protocol.FResponseHead {
		t.Fatalf("read FResponseHead: ft=0x%02x err=%v (%s)", ftype, err, string(payload))
	}
	var rh protocol.ResponseHead
	if err := json.Unmarshal(payload, &rh); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rh.DeclaredTrailers, []string{"X-Stream-Checksum", "X-Stream-Tag"}) {
		t.Fatalf("DeclaredTrailers = %#v, want [X-Stream-Checksum X-Stream-Tag]", rh.DeclaredTrailers)
	}

	var end protocol.EndFrame
	for {
		ft, data, rerr := protocol.ReadFrame(relaySide)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if ft == protocol.FResponseEnd {
			if err := json.Unmarshal(data, &end); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	<-done

	wantFields := []protocol.HeaderField{
		{Name: "X-Stream-Checksum", Value: "sha256:abc123"},
		{Name: "X-Stream-Tag", Value: "t1"},
		{Name: "X-Stream-Tag", Value: "t2"},
	}
	if !reflect.DeepEqual(end.TrailerFields, wantFields) {
		t.Fatalf("EndFrame.TrailerFields = %#v, want %#v", end.TrailerFields, wantFields)
	}
}

func TestServeLocalWSRejectsUnsafeQueryAndDuplicateCriticalHeaders(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	rn := &Runner{Target: ln.Addr().String()}

	// 1. Control character / CRLF in RawQuery must abort before local write.
	r1, a1 := net.Pipe()
	defer r1.Close()
	defer a1.Close()
	go rn.serveLocalWS(context.Background(), a1, protocol.RequestHead{
		Method:   http.MethodGet,
		RawPath:  "/ws/a%2Fb",
		RawQuery: "x=1\r\nX-Injected: bad",
	})
	ft, payload, err := protocol.ReadFrame(r1)
	if err != nil || ft != protocol.FAbort {
		t.Fatalf("expected FAbort on CRLF RawQuery, got ft=0x%02x err=%v (%s)", ft, err, string(payload))
	}

	// 2. Duplicate Sec-WebSocket-Key must abort before local write.
	r2, a2 := net.Pipe()
	defer r2.Close()
	defer a2.Close()
	go rn.serveLocalWS(context.Background(), a2, protocol.RequestHead{
		Method:  http.MethodGet,
		RawPath: "/ws/a%2Fb",
		HeaderFields: []protocol.HeaderField{
			{Name: "Sec-WebSocket-Key", Value: "dGhlIHNhbXBsZSBub25jZQ=="},
			{Name: "Sec-WebSocket-Key", Value: "b3RoZXJub25jZTEyMzQ1Njc="},
			{Name: "Sec-WebSocket-Version", Value: "13"},
		},
	})
	ft2, payload2, err2 := protocol.ReadFrame(r2)
	if err2 != nil || ft2 != protocol.FAbort {
		t.Fatalf("expected FAbort on duplicate Sec-WebSocket-Key, got ft=0x%02x err=%v (%s)", ft2, err2, string(payload2))
	}
}
