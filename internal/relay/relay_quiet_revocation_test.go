package relay

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/protocol"
	"github.com/hashicorp/yamux"
)

// A quiet publisher does not respond to the relay's yamux write half-close.
// Revocation must terminate the admitted HTTP response without its help.
func TestRevocationTerminatesQuietPublisherResponse(t *testing.T) {
	f := newAgentCredMgmtFixture(t)
	f.s.registry.mu.Lock()
	delete(f.s.registry.sessions, "lse-contract")
	f.s.registry.mu.Unlock()
	a, b := net.Pipe()
	relaySession, err := yamux.Client(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	peerSession, err := yamux.Server(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relaySession.Close()
	defer peerSession.Close()
	release := make(chan struct{})
	defer close(release)
	f.s.registry.mu.Lock()
	f.s.registry.sessions["lse-contract"] = &Session{LeaseID: "lse-contract", Generation: 1, Yamux: relaySession, Budget: f.s.budgets.For("lse-contract"), closed: make(chan struct{})}
	f.s.registry.mu.Unlock()
	peerErrors := make(chan error, 2)
	finishOther := make(chan struct{})
	respond := func(other bool) {
		stream, err := peerSession.Accept()
		if err != nil {
			peerErrors <- err
			return
		}
		defer stream.Close()
		ft, payload, err := protocol.ReadFrame(stream)
		if err != nil {
			peerErrors <- err
			return
		}
		if ft != protocol.FRequestHead {
			peerErrors <- &quietTestError{"missing request head"}
			return
		}
		var head protocol.RequestHead
		if err := json.Unmarshal(payload, &head); err != nil {
			peerErrors <- err
			return
		}
		for {
			ft, _, err = protocol.ReadFrame(stream)
			if err != nil {
				peerErrors <- err
				return
			}
			if ft == protocol.FRequestEnd {
				break
			}
		}
		headers := map[string]string{"Content-Type": "text/event-stream"}
		if !other {
			// Even when all advertised bytes arrived, the client must
			// wait for the relay's terminal frame to see a clean EOF.
			headers["Content-Length"] = "13"
		}
		response, err := protocol.MarshalJSON(protocol.ResponseHead{Type: "response_head", Proto: "HTTP/1.1", RequestID: head.RequestID, Status: http.StatusOK, Headers: headers})
		if err == nil {
			err = protocol.WriteFrame(stream, protocol.FResponseHead, response)
		}
		if err == nil {
			err = protocol.WriteFrame(stream, protocol.FResponseData, []byte("data: ready\n\n"))
		}
		if err != nil {
			peerErrors <- err
			return
		}
		if other {
			select {
			case <-finishOther:
				end, _ := protocol.MarshalJSON(protocol.EndFrame{Type: "response_end"})
				if err := protocol.WriteFrame(stream, protocol.FResponseData, []byte("data: still authorized\n\n")); err != nil {
					peerErrors <- err
					return
				}
				if err := protocol.WriteFrame(stream, protocol.FResponseEnd, end); err != nil {
					peerErrors <- err
				}
			case <-release:
			}
			return
		}
		<-release // Deliberately neither read nor close when revocation arrives.
	}
	ts := httptest.NewServer(f.s.Handler())
	defer ts.Close()
	client := ts.Client()
	client.Timeout = 5 * time.Second
	issueAndOpen := func(label string) (key, mcpURL string, body *bufio.Reader, closeBody func()) {
		t.Helper()
		issued := f.signedPost(t, "", []byte(`{"label":"`+label+`","ttl_seconds":86400}`))
		if issued.Code != http.StatusCreated {
			t.Fatalf("issue: %d %s", issued.Code, issued.Body.String())
		}
		var credential struct {
			APIKey string `json:"api_key"`
			MCPURL string `json:"mcp_url"`
		}
		if err := json.Unmarshal(issued.Body.Bytes(), &credential); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(credential.MCPURL)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, ts.URL+u.RequestURI(), strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/list"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = u.Host
		req.Header.Set("Authorization", "Bearer "+credential.APIKey)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "text/event-stream")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { res.Body.Close() })
		body = bufio.NewReader(res.Body)
		first := make([]byte, len("data: ready\n\n"))
		if _, err := io.ReadFull(body, first); err != nil || res.StatusCode != http.StatusOK || string(first) != "data: ready\n\n" {
			t.Fatalf("first event: status=%d body=%q err=%v", res.StatusCode, first, err)
		}
		return credential.APIKey, credential.MCPURL, body, func() { res.Body.Close() }
	}
	go respond(false)
	key, mcpURL, body, closeBody := issueAndOpen("quiet-revocation")
	defer closeBody()
	go respond(true)
	_, _, other, closeOther := issueAndOpen("quiet-unaffected")
	defer closeOther()
	revoked := f.signedDelete(t, credentialIDFromKey(t, key))
	if revoked.Code != http.StatusOK && revoked.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", revoked.Code, revoked.Body.String())
	}
	if rest, err := io.ReadAll(body); !errors.Is(err, io.ErrUnexpectedEOF) || len(rest) != 0 {
		t.Fatalf("revoked client did not see truncation: bytes=%q err=%v", rest, err)
	}
	close(finishOther)
	if rest, err := io.ReadAll(other); err != nil || string(rest) != "data: still authorized\n\n" {
		t.Fatalf("unaffected client did not finish cleanly: bytes=%q err=%v", rest, err)
	}
	select {
	case err := <-peerErrors:
		t.Fatal(err)
	default:
	}
	fresh := f.postMCP(t, key, mcpURL, []byte(`{"jsonrpc":"2.0","id":8,"method":"tools/list"}`))
	if fresh.Code != http.StatusUnauthorized {
		t.Fatalf("fresh request after revoke: %d", fresh.Code)
	}
}

type quietTestError struct{ message string }

func (e *quietTestError) Error() string { return e.message }
