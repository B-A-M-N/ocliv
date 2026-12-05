package relay

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/store"
)

// TestAuditR14_009_CommittedAuthorityInvalidationMatrix qualifies OCL-R14-009
// and SEC-003/004: every canonical AuthorityMutationResult deterministically
// terminates affected HTTP, SSE, and WebSocket streams while preserving
// unrelated authorized streams.
func TestAuditR14_009_CommittedAuthorityInvalidationMatrix(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "ocliv.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer db.Close()

	am, err := newAuthzManager(db)
	if err != nil {
		t.Fatalf("newAuthzManager: %v", err)
	}
	srv := &Server{
		db:      db,
		streams: newStreamRegistry(),
		authz:   am,
	}
	st := srv.authz.Store()

	const (
		tenant     = "t-r14-009"
		routeMgmt  = "route-mgmt"
		routeOther = "route-other"
		cliWrite   = "cli-write"
		cliRead    = "cli-read"
		cliOther   = "cli-other"
	)
	now := time.Now().UTC()

	// Seed management publication with ocliv:write + two clients (cliWrite with
	// ocliv:write, cliRead with mcp:tools only) plus an unrelated route.
	if _, err := st.SetPublicationPolicy(authz.PublicationAuthorityPolicy{
		TenantID:      tenant,
		RouteID:       routeMgmt,
		Purpose:       authz.PurposeManagement,
		AllowedScopes: []string{"mcp:tools", "ocliv:read", "ocliv:write", "offline_access"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id, route string
		scopes    []string
	}{
		{cliWrite, routeMgmt, []string{"mcp:tools", "ocliv:write", "offline_access"}},
		{cliRead, routeMgmt, []string{"mcp:tools", "offline_access"}},
		{cliOther, routeOther, []string{"mcp:tools", "offline_access"}},
	} {
		if err := st.RegisterClient(authz.Client{
			ID:           c.id,
			Tenant:       tenant,
			Route:        c.route,
			RedirectURIs: []string{"https://app.example.test/cb"},
			CreatedAt:    now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateGrant(authz.Grant{
			ClientID:      c.id,
			Tenant:        tenant,
			Route:         c.route,
			Status:        authz.GrantActive,
			AllowedScopes: c.scopes,
			CreatedAt:     now,
			UpdatedAt:     now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	type trackedStream struct {
		ctx      context.Context
		wsClosed *atomic.Bool
	}
	regStream := func(id, route, client, tokenID, scope string) trackedStream {
		ctx, cancel := context.WithCancel(context.Background())
		wsClosed := &atomic.Bool{}
		srv.streams.register(id, activeManagedStream{
			tenantID:   tenant,
			routeID:    route,
			clientID:   client,
			tokenID:    tokenID,
			tokenScope: scope,
			cancel:     cancel,
			closeConn:  func() { wsClosed.Store(true) },
		})
		return trackedStream{ctx: ctx, wsClosed: wsClosed}
	}

	// Register HTTP, SSE, and WebSocket streams for cliWrite, cliRead, and cliOther.
	sWriteHTTP := regStream("http-write", routeMgmt, cliWrite, "jti-w-http", "mcp:tools ocliv:write")
	sWriteSSE := regStream("sse-write", routeMgmt, cliWrite, "jti-w-sse", "mcp:tools ocliv:write")
	sWriteWS := regStream("ws-write", routeMgmt, cliWrite, "jti-w-ws", "mcp:tools ocliv:write")
	sReadSSE := regStream("sse-read", routeMgmt, cliRead, "jti-r-sse", "mcp:tools")
	sOtherWS := regStream("ws-other", routeOther, cliOther, "jti-o-ws", "mcp:tools")

	// 1. Token revocation terminates ONLY the targeted token stream.
	if err := st.RevokeToken("jti-w-http", cliWrite, tenant, routeMgmt); err != nil {
		t.Fatal(err)
	}
	resTok := srv.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
		Kind:     AuthorityMutationTokenRevoke,
		TenantID: tenant,
		RouteID:  routeMgmt,
		TokenID:  "jti-w-http",
	})
	if resTok.CancelledStreams != 1 || sWriteHTTP.ctx.Err() == nil || sWriteSSE.ctx.Err() != nil || sReadSSE.ctx.Err() != nil {
		t.Fatalf("token revocation mismatch: cancelled=%d writeHTTP=%v writeSSE=%v readSSE=%v",
			resTok.CancelledStreams, sWriteHTTP.ctx.Err(), sWriteSSE.ctx.Err(), sReadSSE.ctx.Err())
	}

	// 2. Grant-scope downgrade terminates cliWrite's remaining SSE & WS write
	//    streams, while preserving cliRead (same route!) and cliOther!
	if _, err := st.SetGrantAllowedScopes(cliWrite, tenant, routeMgmt, []string{"mcp:tools", "offline_access"}); err != nil {
		t.Fatal(err)
	}
	resScope := srv.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
		Kind:     AuthorityMutationGrantScopes,
		TenantID: tenant,
		RouteID:  routeMgmt,
		ClientID: cliWrite,
	})
	if resScope.CancelledStreams != 2 || sWriteSSE.ctx.Err() == nil || !sWriteWS.wsClosed.Load() {
		t.Fatalf("grant scope downgrade failed to cancel write SSE+WS: cancelled=%d sse=%v wsClosed=%v",
			resScope.CancelledStreams, sWriteSSE.ctx.Err(), sWriteWS.wsClosed.Load())
	}
	if sReadSSE.ctx.Err() != nil || sOtherWS.ctx.Err() != nil {
		t.Fatalf("grant scope downgrade disturbed unrelated streams: readSSE=%v otherWS=%v", sReadSSE.ctx.Err(), sOtherWS.ctx.Err())
	}

	// 3. Publication disable terminates all remaining streams on routeMgmt
	//    (cliRead) while preserving routeOther (cliOther).
	resDisable := srv.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
		Kind:     AuthorityMutationPublicationDisable,
		TenantID: tenant,
		RouteID:  routeMgmt,
	})
	if resDisable.CancelledStreams != 1 || sReadSSE.ctx.Err() == nil {
		t.Fatalf("publication disable failed to cancel routeMgmt stream: cancelled=%d readSSE=%v",
			resDisable.CancelledStreams, sReadSSE.ctx.Err())
	}
	if sOtherWS.ctx.Err() != nil || sOtherWS.wsClosed.Load() {
		t.Fatal("publication disable on routeMgmt disturbed routeOther stream")
	}

	// 4. Publication delete terminates routeOther stream.
	resDel := srv.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
		Kind:     AuthorityMutationPublicationDelete,
		TenantID: tenant,
		RouteID:  routeOther,
	})
	if resDel.CancelledStreams != 1 || sOtherWS.ctx.Err() == nil || !sOtherWS.wsClosed.Load() {
		t.Fatalf("publication delete failed to cancel routeOther WS stream: cancelled=%d err=%v wsClosed=%v",
			resDel.CancelledStreams, sOtherWS.ctx.Err(), sOtherWS.wsClosed.Load())
	}
}
