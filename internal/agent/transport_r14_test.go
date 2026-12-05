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

// TestAuditR14_007_StreamingRequestTrailersWithRepeatedValues verifies that
// declared visitor request trailers (including repeated trailer values) are
// streamed into the local upstream HTTP request before body EOF without full
// body buffering, while forbidden trailers are stripped.
func TestAuditR14_007_StreamingRequestTrailersWithRepeatedValues(t *testing.T) {
	gotBody := make(chan string, 1)
	gotTrailers := make(chan http.Header, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody <- string(b)
		gotTrailers <- r.Trailer.Clone()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	rn := &Runner{Target: upstream.Listener.Addr().String()}

	relaySide, agentSide := net.Pipe()
	defer relaySide.Close()
	defer agentSide.Close()

	head := protocol.RequestHead{
		Type:      "request_head",
		Proto:     protocol.Version,
		RequestID: "req-r14-007",
		LeaseID:   "lse-1",
		Method:    http.MethodPost,
		Path:      "/upload",
		DeclaredTrailers: []string{
			"X-Req-Checksum",
			"X-Req-Tag",
			"Set-Cookie",
			"X-Ocliv-Verified-Scopes",
		},
		BodyKnown: false,
		BodyLen:   -1,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		rn.serveLocalHTTP(context.Background(), agentSide, head)
	}()

	// Stream two body chunks, then send FRequestEnd with repeated trailer values
	// and forbidden trailers.
	if err := protocol.WriteFrame(relaySide, protocol.FRequestData, []byte("chunk-1-")); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteFrame(relaySide, protocol.FRequestData, []byte("chunk-2")); err != nil {
		t.Fatal(err)
	}
	endRaw, _ := protocol.MarshalJSON(protocol.EndFrame{
		Type: "request_end",
		TrailerFields: []protocol.HeaderField{
			{Name: "X-Req-Checksum", Value: "sha256:abc123"},
			{Name: "X-Req-Tag", Value: "first"},
			{Name: "X-Req-Tag", Value: "second"},
			{Name: "Set-Cookie", Value: "evil=1"},
			{Name: "X-Ocliv-Verified-Scopes", Value: "ocliv:write"},
		},
	})
	if err := protocol.WriteFrame(relaySide, protocol.FRequestEnd, endRaw); err != nil {
		t.Fatal(err)
	}

	// Drain response frames so serveLocalHTTP completes cleanly.
	for {
		ft, _, err := protocol.ReadFrame(relaySide)
		if err != nil {
			t.Fatalf("read response frame: %v", err)
		}
		if ft == protocol.FResponseEnd {
			break
		}
	}
	<-done

	if body := <-gotBody; body != "chunk-1-chunk-2" {
		t.Fatalf("upstream body = %q, want chunk-1-chunk-2", body)
	}
	tr := <-gotTrailers
	if got := tr.Values("X-Req-Checksum"); !reflect.DeepEqual(got, []string{"sha256:abc123"}) {
		t.Fatalf("X-Req-Checksum = %#v, want [sha256:abc123]", got)
	}
	if got := tr.Values("X-Req-Tag"); !reflect.DeepEqual(got, []string{"first", "second"}) {
		t.Fatalf("X-Req-Tag = %#v, want [first second]", got)
	}
	if len(tr.Values("Set-Cookie")) != 0 || len(tr.Values("X-Ocliv-Verified-Scopes")) != 0 {
		t.Fatalf("forbidden request trailers leaked to upstream: %#v", tr)
	}
}

// TestAuditR14_008_SymmetricResponseCapabilityNegotiation verifies that a
// modern publisher talking to a legacy relay (empty negotiated capabilities)
// omits enhanced HeaderFields and response trailer frames while retaining the
// compatible legacy Headers map.
func TestAuditR14_008_SymmetricResponseCapabilityNegotiation(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("X-Multi", "v1")
		w.Header().Add("X-Multi", "v2")
		w.Header().Add("Trailer", "X-Resp-Check")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("payload"))
		w.Header().Set("X-Resp-Check", "ok")
	}))
	defer upstream.Close()

	rn := &Runner{Target: upstream.Listener.Addr().String()}

	relaySide, agentSide := net.Pipe()
	defer relaySide.Close()
	defer agentSide.Close()

	head := protocol.RequestHead{
		Type:      "request_head",
		Proto:     protocol.Version,
		RequestID: "req-r14-008",
		LeaseID:   "lse-1",
		Method:    http.MethodGet,
		Path:      "/legacy",
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		// Empty negotiatedCaps simulates an older relay that advertised no
		// transport fidelity capabilities.
		rn.serveLocalHTTPWithCaps(context.Background(), agentSide, head, nil)
	}()

	endRaw, _ := protocol.MarshalJSON(protocol.EndFrame{Type: "request_end"})
	_ = protocol.WriteFrame(relaySide, protocol.FRequestEnd, endRaw)

	ft, payload, err := protocol.ReadFrame(relaySide)
	if err != nil || ft != protocol.FResponseHead {
		t.Fatalf("expected FResponseHead, got ft=%d err=%v", ft, err)
	}
	var rh protocol.ResponseHead
	if err := json.Unmarshal(payload, &rh); err != nil {
		t.Fatal(err)
	}
	if len(rh.HeaderFields) != 0 {
		t.Fatalf("legacy relay unexpectedly received HeaderFields: %#v", rh.HeaderFields)
	}
	if len(rh.DeclaredTrailers) != 0 {
		t.Fatalf("legacy relay unexpectedly received DeclaredTrailers: %#v", rh.DeclaredTrailers)
	}
	if rh.Headers["X-Multi"] == "" {
		t.Fatalf("legacy relay missing fallback Headers[X-Multi]: %#v", rh.Headers)
	}

	for {
		ft, payload, err := protocol.ReadFrame(relaySide)
		if err != nil {
			t.Fatal(err)
		}
		if ft == protocol.FResponseEnd {
			var end protocol.EndFrame
			if err := json.Unmarshal(payload, &end); err != nil {
				t.Fatal(err)
			}
			if len(end.TrailerFields) != 0 || len(end.Trailers) != 0 {
				t.Fatalf("legacy relay unexpectedly received response trailers: %+v", end)
			}
			break
		}
	}
	<-done
}
