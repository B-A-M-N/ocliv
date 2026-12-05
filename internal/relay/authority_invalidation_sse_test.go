package relay

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/protocol"
	"github.com/B-A-M-N/ocliv/internal/store"
)

// TestLiveSSEStreamTerminatedOnCommittedAuthorityRevocation verifies end-to-end
// that an open long-lived SSE stream admitted under managed OAuth terminates
// immediately when invalidateCommittedAuthority runs for client revocation,
// while an unrelated client's live SSE stream remains connected (SEC-003/004).
func TestLiveSSEStreamTerminatedOnCommittedAuthorityRevocation(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), relayDBName))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer db.Close()
	mgr, err := newAuthzManager(db)
	if err != nil {
		t.Fatalf("newAuthzManager: %v", err)
	}
	s := &Server{
		db:      db,
		authz:   mgr,
		streams: newStreamRegistry(),
		mcpHost: "edge.test",
		mcpPort: 443,
	}
	now := time.Now().UTC()

	for _, cid := range []string{"cli-sse-victim", "cli-sse-bystander"} {
		if err := s.authz.Store().RegisterClient(authz.Client{
			ID:           cid,
			Tenant:       "tenant-sse",
			Route:        "route-sse",
			ClientMode:   "public",
			RedirectURIs: []string{"https://app.example.test/cb"},
			CreatedAt:    now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.authz.Store().CreateGrant(authz.Grant{
			ClientID: cid,
			Tenant:   "tenant-sse",
			Route:    "route-sse",
			Status:   authz.GrantActive,
		}); err != nil {
			t.Fatal(err)
		}
	}

	startSSE := func(clientID, tokenID string) (done <-chan struct{}, firstEvent <-chan struct{}, cleanup func()) {
		relayEnd, agentEnd := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		reqID := "sse-" + clientID
		s.streams.register(reqID, activeManagedStream{
			tenantID:  "tenant-sse",
			routeID:   "route-sse",
			clientID:  clientID,
			tokenID:   tokenID,
			cancel:    cancel,
			closeConn: func() { _ = relayEnd.Close() },
		})

		req := httptest.NewRequest(http.MethodGet, "https://edge.test/r/route-sse/mcp", nil).WithContext(ctx)
		w := httptest.NewRecorder()
		tgt := &routeTarget{
			LeaseID:   "lse-sse",
			TenantID:  "tenant-sse",
			RouteID:   "route-sse",
			ExpiresAt: time.Now().Add(10 * time.Minute),
		}
		x := newHTTPExchange(s, w, req, relayEnd, tgt)
		x.headTimeout = 2 * time.Second

		evCh := make(chan struct{})
		doneCh := make(chan struct{})

		go func() {
			defer close(doneCh)
			defer s.streams.unregister(reqID)
			defer func() {
				if r := recover(); r != nil && r != http.ErrAbortHandler {
					panic(r)
				}
			}()
			x.run()
		}()

		go func() {
			// Drain request_end from relay upload goroutine.
			_, _, _ = protocol.ReadFrame(agentEnd)
			rhRaw, _ := protocol.MarshalJSON(protocol.ResponseHead{
				Type:    "response_head",
				Proto:   protocol.Version,
				Status:  http.StatusOK,
				Headers: map[string]string{"Content-Type": "text/event-stream"},
			})
			_ = protocol.WriteFrame(agentEnd, protocol.FResponseHead, rhRaw)
			_ = protocol.WriteFrame(agentEnd, protocol.FResponseData, []byte("data: hello\n\n"))
			close(evCh)
			// Hold the SSE stream open until closed by revocation or test cleanup.
			_, _, _ = protocol.ReadFrame(agentEnd)
		}()

		return doneCh, evCh, func() {
			cancel()
			_ = relayEnd.Close()
			_ = agentEnd.Close()
		}
	}

	victimDone, victimReady, victimCleanup := startSSE("cli-sse-victim", "jti-victim")
	defer victimCleanup()
	bystanderDone, bystanderReady, bystanderCleanup := startSSE("cli-sse-bystander", "jti-bystander")
	defer bystanderCleanup()

	select {
	case <-victimReady:
	case <-time.After(2 * time.Second):
		t.Fatal("victim SSE stream did not emit initial event")
	}
	select {
	case <-bystanderReady:
	case <-time.After(2 * time.Second):
		t.Fatal("bystander SSE stream did not emit initial event")
	}

	// Revoke ONLY the victim client through the centralized invalidator.
	if err := s.authz.Store().RevokeGrant("cli-sse-victim", "tenant-sse", "route-sse"); err != nil {
		t.Fatal(err)
	}
	if err := s.authz.Store().RevokeClient("cli-sse-victim"); err != nil {
		t.Fatal(err)
	}
	cancelled := s.invalidateCommittedAuthority(AuthorityInvalidationTarget{
		Kind:     AuthorityInvalidationClient,
		TenantID: "tenant-sse",
		RouteID:  "route-sse",
		ClientID: "cli-sse-victim",
	})
	if cancelled != 1 {
		t.Fatalf("expected exactly 1 cancelled SSE stream, got %d", cancelled)
	}

	select {
	case <-victimDone:
	case <-time.After(2 * time.Second):
		t.Fatal("victim SSE stream did not terminate promptly after client revocation")
	}

	// Bystander must still be alive.
	select {
	case <-bystanderDone:
		t.Fatal("unrelated bystander SSE stream was terminated by victim revocation")
	case <-time.After(150 * time.Millisecond):
	}

	// Now invalidate the whole route (simulating publication disable/revocation)
	// and verify the bystander SSE stream terminates immediately.
	cancelledRoute := s.invalidateCommittedAuthority(AuthorityInvalidationTarget{
		Kind:     AuthorityInvalidationRoute,
		TenantID: "tenant-sse",
		RouteID:  "route-sse",
	})
	if cancelledRoute != 1 {
		t.Fatalf("expected route invalidation to cancel 1 stream, got %d", cancelledRoute)
	}
	select {
	case <-bystanderDone:
	case <-time.After(2 * time.Second):
		t.Fatal("bystander SSE stream did not terminate after route invalidation")
	}
}

// TestLiveStreamRevocationOnManagementScopeReductionAndWebSocketClose verifies
// OCL-R13-008 & OCL-R13-009: reducing a publication's management write scope
// terminates active write-scoped HTTP/WebSocket streams while leaving
// read-scoped streams connected.
func TestLiveStreamRevocationOnManagementScopeReductionAndWebSocketClose(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), relayDBName))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer db.Close()
	mgr, err := newAuthzManager(db)
	if err != nil {
		t.Fatalf("newAuthzManager: %v", err)
	}
	s := &Server{
		db:      db,
		authz:   mgr,
		streams: newStreamRegistry(),
		mcpHost: "edge.test",
		mcpPort: 443,
	}
	now := time.Now().UTC()
	if _, err := s.authz.Store().SetPublicationPolicy(authz.PublicationAuthorityPolicy{
		TenantID:      "t-scope",
		RouteID:       "r-scope",
		Purpose:       authz.PurposeManagement,
		AllowedScopes: []string{"mcp:tools", "ocliv:read", "ocliv:write", "offline_access"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cid    string
		scopes []string
	}{
		{"cli-writer", []string{"mcp:tools", "ocliv:write", "offline_access"}},
		{"cli-reader", []string{"mcp:tools", "offline_access"}},
	} {
		if err := s.authz.Store().RegisterClient(authz.Client{
			ID:           tc.cid,
			Tenant:       "t-scope",
			Route:        "r-scope",
			ClientMode:   "public",
			RedirectURIs: []string{"https://app.example.test/cb"},
			CreatedAt:    now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.authz.Store().CreateGrant(authz.Grant{
			ClientID:      tc.cid,
			Tenant:        "t-scope",
			Route:         "r-scope",
			Status:        authz.GrantActive,
			AllowedScopes: tc.scopes,
		}); err != nil {
			t.Fatal(err)
		}
	}

	writerCtx, writerCancel := context.WithCancel(context.Background())
	defer writerCancel()
	writerClosed := false
	s.streams.register("ws-writer-1", activeManagedStream{
		tenantID:       "t-scope",
		routeID:        "r-scope",
		clientID:       "cli-writer",
		tokenID:        "jti-w1",
		tokenScope:     "mcp:tools ocliv:write",
		policyRevision: 1,
		leaseID:        "lse-1",
		cancel:         writerCancel,
		closeConn:      func() { writerClosed = true },
	})

	readerCtx, readerCancel := context.WithCancel(context.Background())
	defer readerCancel()
	readerClosed := false
	s.streams.register("ws-reader-1", activeManagedStream{
		tenantID:       "t-scope",
		routeID:        "r-scope",
		clientID:       "cli-reader",
		tokenID:        "jti-r1",
		tokenScope:     "mcp:tools",
		policyRevision: 1,
		leaseID:        "lse-1",
		cancel:         readerCancel,
		closeConn:      func() { readerClosed = true },
	})

	// Downgrade publication policy to remove ocliv:write.
	if _, err := s.authz.Store().SetPublicationPolicy(authz.PublicationAuthorityPolicy{
		TenantID:      "t-scope",
		RouteID:       "r-scope",
		Purpose:       authz.PurposeMCP,
		AllowedScopes: []string{"mcp:tools", "offline_access"},
	}); err != nil {
		t.Fatal(err)
	}
	cancelled := s.invalidateCommittedAuthority(AuthorityInvalidationTarget{
		Kind:     AuthorityInvalidationPolicyEval,
		TenantID: "t-scope",
		RouteID:  "r-scope",
	})
	if cancelled != 1 {
		t.Fatalf("expected 1 invalidated write stream, got %d", cancelled)
	}
	if writerCtx.Err() == nil || !writerClosed {
		t.Fatal("write-scoped WebSocket stream was not terminated after management scope reduction")
	}
	if readerCtx.Err() != nil || readerClosed {
		t.Fatal("read-scoped WebSocket stream was unexpectedly terminated by write scope reduction")
	}
}
