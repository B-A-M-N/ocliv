package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/protocol"
)

func TestHTTPHeadCancellationDistinguishesIncompleteVisitorUpload(t *testing.T) {
	for _, tc := range []struct {
		name          string
		cancelVisitor bool
		bodyComplete  bool
		want          int
	}{
		{"incomplete visitor upload", true, false, http.StatusBadRequest},
		{"complete visitor upload", true, true, http.StatusUnauthorized},
		{"authority cancellation", false, false, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			visitorCtx, cancelVisitor := context.WithCancel(context.Background())
			defer cancelVisitor()
			authorityCtx, cancelAuthority := context.WithCancel(visitorCtx)
			defer cancelAuthority()
			request := httptest.NewRequestWithContext(authorityCtx, http.MethodPost, "/", strings.NewReader("body"))
			w := httptest.NewRecorder()
			stream, peer := net.Pipe()
			defer stream.Close()
			defer peer.Close()
			x := newHTTPExchange(nil, w, request, stream, &routeTarget{})
			x.visitorCtx = visitorCtx
			x.bodyReadComplete.Store(tc.bodyComplete)
			x.headDeadline = time.NewTimer(time.Minute)
			defer x.headDeadline.Stop()
			if tc.cancelVisitor {
				cancelVisitor()
			} else {
				cancelAuthority()
			}
			// Leave the uploader's outcome channel empty. The visitor
			// cancellation may become visible before its Read returns.
			if !x.waitHead() || w.Code != tc.want {
				t.Fatalf("status=%d, want %d", w.Code, tc.want)
			}
		})
	}
}

func TestExchangeStreamInterruptCannotBeUndone(t *testing.T) {
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	stream := asExchangeStream(local)
	ctx := context.Background()
	if !stream.admit(ctx) {
		t.Fatal("a live stream denied admission")
	}
	started := make(chan struct{}, 2)
	results := make(chan error, 2)
	go func() {
		started <- struct{}{}
		_, err := stream.Read(make([]byte, 1))
		results <- err
	}()
	go func() {
		started <- struct{}{}
		_, err := stream.Write([]byte{1})
		results <- err
	}()
	<-started
	<-started
	stream.interrupt()
	for _, err := range []error{
		stream.SetReadDeadline(time.Time{}),
		stream.SetWriteDeadline(time.Now().Add(time.Hour)),
		stream.SetDeadline(time.Time{}),
	} {
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("deadline changed after interruption: %v", err)
		}
	}
	for range 2 {
		select {
		case err := <-results:
			// net.Pipe reports ErrClosedPipe when its Close wins over
			// the expired deadline. Both outcomes terminate the I/O.
			if !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, net.ErrClosed) &&
				!errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("interrupted I/O: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("interrupted I/O did not return")
		}
	}
	if stream.admit(ctx) {
		t.Fatal("an interrupted stream admitted another operation")
	}
	stream.interrupt()
}

type responseHeadBarrier struct {
	http.ResponseWriter
	once    sync.Once
	reached chan struct{}
	resume  chan struct{}
}

func (w *responseHeadBarrier) Header() http.Header {
	w.once.Do(func() {
		close(w.reached)
		<-w.resume
	})
	return w.ResponseWriter.Header()
}

func (w *responseHeadBarrier) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func TestCancellationWinsBeforeResponseHeadCommit(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reached, resume := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	}()
	s, _ := newLifecycleServer(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrapped := &responseHeadBarrier{ResponseWriter: w, reached: reached, resume: resume}
		s.serveHTTP(wrapped, r.WithContext(ctx), conn, &routeTarget{}, r.Context(), false)
	}))
	defer ts.CloseClientConnections()
	t.Cleanup(ts.Close)

	clientDone := make(chan error, 1)
	go func() {
		req, err := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
		if err != nil {
			clientDone <- err
			return
		}
		client := &http.Client{Timeout: 5 * time.Second}
		response, err := client.Do(req)
		if response != nil {
			defer response.Body.Close()
		}
		clientDone <- err
	}()
	_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
	if ft, _, err := protocol.ReadFrame(peer); err != nil || ft != protocol.FRequestEnd {
		t.Fatalf("upload end: frame=%d err=%v", ft, err)
	}
	writeResponseFrame(t, peer, protocol.FResponseHead, protocol.ResponseHead{Status: http.StatusOK})
	select {
	case <-reached:
	case <-time.After(2 * time.Second):
		t.Fatal("response head did not reach the commitment barrier")
	}
	cancel()
	close(resume)
	select {
	case err := <-clientDone:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("client received a response after cancellation: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client did not observe the aborted response")
	}
}

func TestHTTPResponseCancellationAtCommitBoundaries(t *testing.T) {
	for _, boundary := range []string{"before read", "end waits for upload"} {
		t.Run(boundary, func(t *testing.T) {
			conn, peer := net.Pipe()
			defer conn.Close()
			defer peer.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			allowRead := make(chan struct{})
			uploadOK := make(chan struct{})
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "started")
				w.(http.Flusher).Flush()
				x := &httpExchange{w: w, r: r, stream: asExchangeStream(conn), ctx: ctx,
					t: &routeTarget{}, headStatus: http.StatusOK, uploadOk: uploadOK,
					headTimeout: time.Minute}
				x.lastProgress.Store(time.Now().UnixNano())
				select {
				case <-allowRead:
				case <-r.Context().Done():
					return
				}
				x.streamBody()
			}))
			defer ts.Close()
			client := ts.Client()
			client.Timeout = 5 * time.Second
			response, err := client.Get(ts.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			prefix := make([]byte, len("started"))
			if _, err := io.ReadFull(response.Body, prefix); err != nil || string(prefix) != "started" {
				t.Fatalf("response prefix %q: %v", prefix, err)
			}
			if boundary == "before read" {
				cancel()
				close(allowRead)
			} else {
				close(allowRead)
				_ = peer.SetWriteDeadline(time.Now().Add(2 * time.Second))
				// net.Pipe completes this write only after the relay has
				// consumed the frame. Final delivery still needs upload proof.
				writeResponseFrame(t, peer, protocol.FResponseEnd, protocol.EndFrame{Type: "response_end"})
				cancel()
				close(uploadOK)
			}
			if tail, err := io.ReadAll(response.Body); !errors.Is(err, io.ErrUnexpectedEOF) || len(tail) != 0 {
				t.Fatalf("client observed a clean terminal response: tail=%q err=%v", tail, err)
			}
		})
	}
}
