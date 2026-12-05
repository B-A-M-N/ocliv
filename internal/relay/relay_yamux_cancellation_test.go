package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime/pprof"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/B-A-M-N/ocliv/internal/protocol"
)

type countingResponseWriter struct {
	http.ResponseWriter
	written *atomic.Int64
}

func (w countingResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w countingResponseWriter) Write(data []byte) (int, error) {
	n, err := w.ResponseWriter.Write(data)
	w.written.Add(int64(n))
	return n, err
}

func TestCancelledResponseUnblocksSlowVisitor(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int
	}{{"HTTP1", 1}, {"HTTP2", 2}} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newLifecycleServer(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			relaySide, publisher := net.Pipe()
			defer publisher.Close()
			defer relaySide.Close()
			done := make(chan struct{})
			var written atomic.Int64
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/healthy" {
					_, _ = io.WriteString(w, r.RemoteAddr)
					return
				}
				defer close(done)
				w.Header().Set("X-Test-Connection", r.RemoteAddr)
				w.WriteHeader(http.StatusOK)
				x := &httpExchange{srv: s, w: countingResponseWriter{w, &written}, r: r, stream: relaySide, ctx: ctx,
					t: &routeTarget{}, headStatus: http.StatusOK, uploadClean: true}
				x.streamBody()
			}))
			server.EnableHTTP2 = tc.version == 2
			server.Config.ConnContext = TLSVisitorConnContext
			server.StartTLS()
			defer server.Close()
			defer cancel()
			go func() {
				frame := bytes.Repeat([]byte("a"), 32*1024)
				for protocol.WriteFrame(publisher, protocol.FResponseData, frame) == nil {
				}
			}()
			req, err := http.NewRequest(http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			server.Client().Timeout = 10 * time.Second
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.ProtoMajor != tc.version {
				t.Fatalf("negotiated %s", resp.Proto)
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				before := written.Load()
				time.Sleep(100 * time.Millisecond)
				if before > 64*1024 && written.Load() == before {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("visitor did not apply backpressure")
				}
			}
			cancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				var stacks bytes.Buffer
				_ = pprof.Lookup("goroutine").WriteTo(&stacks, 2)
				t.Fatalf("canceled handler did not release the blocked response write\n%s", stacks.String())
			}
			if tc.version == 2 {
				follow, err := server.Client().Get(server.URL + "/healthy")
				if err != nil {
					t.Fatal(err)
				}
				defer follow.Body.Close()
				remoteAddr, err := io.ReadAll(follow.Body)
				if err != nil || string(remoteAddr) != resp.Header.Get("X-Test-Connection") {
					t.Fatalf("HTTP/2 did not retain the connection: %q, %v", remoteAddr, err)
				}
			}
		})
	}
}

type pausedYamuxWriter struct {
	net.Conn
	pause   atomic.Bool
	blocked chan struct{}
	resume  chan struct{}
	once    sync.Once
}

func (c *pausedYamuxWriter) Write(data []byte) (int, error) {
	if c.pause.Load() {
		c.once.Do(func() { close(c.blocked) })
		<-c.resume
	}
	return c.Conn.Write(data)
}

func TestExchangeCloseDoesNotWaitForYamuxSessionWriter(t *testing.T) {
	relayConn, publisher := net.Pipe()
	gated := &pausedYamuxWriter{Conn: relayConn, blocked: make(chan struct{}), resume: make(chan struct{})}
	config := yamux.DefaultConfig()
	config.EnableKeepAlive = false
	config.ConnectionWriteTimeout = 2 * time.Second
	client, err := yamux.Client(gated, config)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := yamux.Server(publisher, config)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var resume sync.Once
	defer resume.Do(func() { close(gated.resume) })

	a, err := client.Open()
	if err != nil {
		t.Fatal(err)
	}
	peerA, err := server.Accept()
	if err != nil {
		t.Fatal(err)
	}
	b, err := client.Open()
	if err != nil {
		t.Fatal(err)
	}
	peerB, err := server.Accept()
	if err != nil {
		t.Fatal(err)
	}

	gated.pause.Store(true)
	unrelated := make(chan error, 1)
	go func() {
		_, err := b.Write([]byte("unrelated"))
		unrelated <- err
	}()
	select {
	case <-gated.blocked:
	case <-time.After(time.Second):
		t.Fatal("Yamux writer did not enter the transport barrier")
	}
	closed := make(chan struct{})
	exchange := asExchangeStream(a)
	go func() {
		defer close(closed)
		exchange.interrupt()
		_ = exchange.Close()
	}()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("exchange cleanup waited for the shared session writer")
	}
	resume.Do(func() { close(gated.resume) })
	deadline := time.Now().Add(time.Second)
	_ = peerA.SetReadDeadline(deadline)
	_ = peerB.SetReadDeadline(deadline)
	if _, err := peerA.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("closed peer returned %v, want EOF", err)
	}
	value := make([]byte, len("unrelated"))
	if _, err := io.ReadFull(peerB, value); err != nil || string(value) != "unrelated" {
		t.Fatalf("unrelated exchange: bytes=%q err=%v", value, err)
	}
	if err := <-unrelated; err != nil {
		t.Fatal(err)
	}
}

// A real yamux Close half-closes writes, so a quiet response reader must be
// interrupted independently when its authorization context is cancelled.
func TestYamuxQuietResponseCancellationIsImmediateAndIsolated(t *testing.T) {
	relayConn, agentConn := net.Pipe()
	defer relayConn.Close()
	defer agentConn.Close()
	relaySession, err := yamux.Client(relayConn, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relaySession.Close()
	agentSession, err := yamux.Server(agentConn, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer agentSession.Close()

	s, _ := newLifecycleServer(t)
	type active struct {
		peer   net.Conn
		writer *hijackRecorder
		cancel context.CancelFunc
		done   chan struct{}
	}
	open := func() active {
		t.Helper()
		relayStream, err := relaySession.Open()
		if err != nil {
			t.Fatal(err)
		}
		agentStream, err := agentSession.Accept()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		writer := newHijackRecorder(t)
		t.Cleanup(func() { cancel(); writer.testEnd.Close() })
		x := &httpExchange{srv: s, w: writer, stream: relayStream, ctx: ctx,
			t:          &routeTarget{LeaseID: "yamux-revoke", ExpiresAt: time.Now().Add(time.Hour)},
			headStatus: 200, uploadClean: true}
		done := make(chan struct{})
		go func() { defer close(done); x.streamBody() }()
		return active{peer: agentStream, writer: writer, cancel: cancel, done: done}
	}
	waitBody := func(w *hijackRecorder, want string) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			w.mu.Lock()
			got := w.body.String()
			w.mu.Unlock()
			if got == want {
				return
			}
			select {
			case <-deadline:
				t.Fatalf("response body = %q, want %q", got, want)
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	a, b := open(), open()
	defer a.peer.Close()
	defer b.peer.Close()
	if err := protocol.WriteFrame(a.peer, protocol.FResponseData, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteFrame(b.peer, protocol.FResponseData, []byte("b")); err != nil {
		t.Fatal(err)
	}
	waitBody(a.writer, "a")
	waitBody(b.writer, "b")

	a.cancel()
	select {
	case <-a.done:
	case <-time.After(time.Second):
		t.Fatal("cancelled quiet yamux response remained blocked until upstream activity")
	}
	select {
	case <-b.done:
		t.Fatal("cancelling one response stopped an unrelated response")
	default:
	}
	if err := protocol.WriteFrame(b.peer, protocol.FResponseData, []byte("2")); err != nil {
		t.Fatal(err)
	}
	waitBody(b.writer, "b2")
	writeResponseFrame(t, b.peer, protocol.FResponseEnd, protocol.EndFrame{Type: "response_end"})
	select {
	case <-b.done:
	case <-time.After(time.Second):
		t.Fatal("unrelated response did not finish normally")
	}
}

// delayedBufferedFrame models yamux returning a frame that was already
// buffered when cancellation occurred, while the close callback is delayed.
type delayedBufferedFrame struct {
	net.Conn
	frame        *bytes.Reader
	readOnce     sync.Once
	closeOnce    sync.Once
	readStarted  chan struct{}
	allowRead    chan struct{}
	closeStarted chan struct{}
	allowClose   chan struct{}
}

func (c *delayedBufferedFrame) Read(p []byte) (int, error) {
	c.readOnce.Do(func() { close(c.readStarted); <-c.allowRead })
	return c.frame.Read(p)
}

func (c *delayedBufferedFrame) SetReadDeadline(time.Time) error { return nil }

func (c *delayedBufferedFrame) Close() error {
	c.closeOnce.Do(func() { close(c.closeStarted) })
	<-c.allowClose
	return c.Conn.Close()
}

func TestCancelledBufferedResponseIsNotForwarded(t *testing.T) {
	var frame bytes.Buffer
	if err := protocol.WriteFrame(&frame, protocol.FResponseData, []byte("late")); err != nil {
		t.Fatal(err)
	}
	relayEnd, agentEnd := net.Pipe()
	defer agentEnd.Close()
	stream := &delayedBufferedFrame{
		Conn: relayEnd, frame: bytes.NewReader(frame.Bytes()),
		readStarted: make(chan struct{}), allowRead: make(chan struct{}),
		closeStarted: make(chan struct{}), allowClose: make(chan struct{}),
	}
	defer close(stream.allowClose)
	s, _ := newLifecycleServer(t)
	w := newHijackRecorder(t)
	defer w.testEnd.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	x := &httpExchange{srv: s, w: w, stream: stream, ctx: ctx,
		t:          &routeTarget{LeaseID: "buffered-revoke", ExpiresAt: time.Now().Add(time.Hour)},
		headStatus: 200, uploadClean: true}
	done := make(chan struct{})
	go func() { defer close(done); x.streamBody() }()
	select {
	case <-stream.readStarted:
	case <-time.After(time.Second):
		t.Fatal("response reader did not start")
	}
	cancel()
	select {
	case <-stream.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("cancellation did not reach the stream")
	}
	// Let the buffered frame arrive while the close callback is still blocked.
	close(stream.allowRead)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled response did not terminate")
	}
	w.mu.Lock()
	got := w.body.String()
	w.mu.Unlock()
	if got != "" {
		t.Fatalf("forwarded bytes after cancellation: %q", got)
	}
}
