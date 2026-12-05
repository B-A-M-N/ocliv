package relay

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

// exchangeStream orders cancellation against frame admission and deadline
// changes. Admission reserves one operation; bytes already admitted to I/O
// cannot be recalled. The lock never covers a potentially blocking write.
type exchangeStream struct {
	net.Conn
	mu          sync.Mutex
	interrupted bool
}

func asExchangeStream(conn net.Conn) *exchangeStream {
	if stream, ok := conn.(*exchangeStream); ok {
		return stream
	}
	return &exchangeStream{Conn: conn}
}

func (s *exchangeStream) admit(ctx context.Context) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.interrupted && ctx.Err() == nil
}

func (s *exchangeStream) deadline(set func(time.Time) error, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.interrupted {
		return net.ErrClosed
	}
	return set(at)
}

func (s *exchangeStream) SetDeadline(at time.Time) error {
	return s.deadline(s.Conn.SetDeadline, at)
}

func (s *exchangeStream) SetReadDeadline(at time.Time) error {
	return s.deadline(s.Conn.SetReadDeadline, at)
}

func (s *exchangeStream) SetWriteDeadline(at time.Time) error {
	return s.deadline(s.Conn.SetWriteDeadline, at)
}

// Close and cancellation share ownership. A deferred Close must never call
// Yamux directly or wait for a congested session writer to deliver FIN.
func (s *exchangeStream) Close() error {
	s.interrupt()
	return nil
}

func (s *exchangeStream) interrupt() {
	if s.stopIO() {
		s.closeTransport()
	}
}

func (s *exchangeStream) stopIO() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.interrupted {
		return false
	}
	s.interrupted = true
	// Yamux Close alone half-closes the stream. Expire both directions
	// first so subsequent deadline changes cannot reopen blocked I/O.
	at := time.Now()
	_ = s.Conn.SetReadDeadline(at)
	_ = s.Conn.SetWriteDeadline(at)
	return true
}

func (s *exchangeStream) closeTransport() {
	if _, ok := s.Conn.(*yamux.Stream); ok {
		// Yamux sends FIN through the shared session queue. Revocation
		// must not wait for that queue before interrupting other streams.
		go s.Conn.Close()
		return
	}
	_ = s.Conn.Close()
}

func boundedAbort(stream net.Conn, code, reason string) {
	if err := stream.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err == nil {
		_ = sendAbort(stream, code, reason)
	}
}

// watchExchangeLease enforces lease expiry even when the publisher sends
// nothing. Lease renewals can extend the original deadline.
func (s *Server) watchExchangeLease(ctx context.Context, target *routeTarget, expire func()) {
	if target.ExpiresAt.IsZero() {
		return
	}
	timer := time.NewTimer(max(0, time.Until(target.ExpiresAt)))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			expiry, active := s.currentLeaseExpiry(target)
			if !active || !expiry.IsZero() && !expiry.After(time.Now().UTC()) {
				expire()
				return
			}
			if expiry.IsZero() {
				return
			}
			timer.Reset(time.Until(expiry))
		}
	}
}
