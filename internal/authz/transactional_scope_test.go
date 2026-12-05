package authz

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/store"
)

// TestAuditR14_001_TransactionalScopeAuthorityEnforcement verifies OCL-R14-001
// across BOTH SQLite and MemStore implementations with deterministic
// concurrency barriers: a scope reduction committed before credential issuance
// prevents code consumption, opaque refresh rotation, opaque refresh extension,
// and public JWT refresh burn inside the credential transaction itself.
func TestAuditR14_001_TransactionalScopeAuthorityEnforcement(t *testing.T) {
	factories := []struct {
		name string
		make func(t *testing.T) Store
	}{
		{
			name: "SQLite",
			make: func(t *testing.T) Store {
				db, err := store.Open(filepath.Join(t.TempDir(), "r14-001.db"))
				if err != nil {
					t.Fatalf("store.Open: %v", err)
				}
				t.Cleanup(func() { _ = db.Close() })
				return NewSQLStore(db.SQL())
			},
		},
		{
			name: "MemStore",
			make: func(t *testing.T) Store {
				return NewMemStore()
			},
		},
	}

	for _, tc := range factories {
		t.Run(tc.name, func(t *testing.T) {
			st := tc.make(t)
			const (
				tenant   = "t-r14"
				route    = "route-r14-mgmt"
				clientID = "cli-r14-mgmt"
				writeSc  = "mcp:tools ocliv:write offline_access"
			)
			now := time.Now().UTC()

			// Configure management publication with ocliv:write.
			if _, err := st.SetPublicationPolicy(PublicationAuthorityPolicy{
				TenantID:      tenant,
				RouteID:       route,
				Purpose:       PurposeManagement,
				AllowedScopes: []string{"mcp:tools", "ocliv:read", "ocliv:write", "offline_access"},
			}); err != nil {
				t.Fatalf("SetPublicationPolicy: %v", err)
			}
			if err := st.RegisterClient(Client{
				ID:           clientID,
				Tenant:       tenant,
				Route:        route,
				ClientMode:   "confidential",
				RedirectURIs: []string{"https://app.example.test/cb"},
				CreatedAt:    now,
			}); err != nil {
				t.Fatalf("RegisterClient: %v", err)
			}
			if err := st.CreateGrant(Grant{
				ClientID:      clientID,
				Tenant:        tenant,
				Route:         route,
				Status:        GrantActive,
				AllowedScopes: []string{"mcp:tools", "ocliv:write", "offline_access"},
				CreatedAt:     now,
				UpdatedAt:     now,
			}); err != nil {
				t.Fatalf("CreateGrant: %v", err)
			}

			// Seed credentials prepared BEFORE scope reduction:
			// 1. Authorization code carrying ocliv:write
			if err := st.CreateCode(Code{
				Code:            "code-r14-write",
				ClientID:        clientID,
				Tenant:          tenant,
				Route:           route,
				RedirectURI:     "https://app.example.test/cb",
				Challenge:       "ch",
				ChallengeMethod: "S256",
				Scope:           writeSc,
				ExpiresAt:       now.Add(5 * time.Minute),
			}); err != nil {
				t.Fatalf("CreateCode: %v", err)
			}
			// 2. Opaque refresh token for rotation
			if err := st.CreateOpaqueRefresh(OpaqueRefresh{
				TokenHash:         "hash-rot-1",
				ClientID:          clientID,
				Tenant:            tenant,
				Route:             route,
				Scope:             writeSc,
				ExpiresAt:         now.Add(time.Hour),
				AbsoluteExpiresAt: now.Add(24 * time.Hour),
				LastUsedAt:        now,
			}); err != nil {
				t.Fatalf("CreateOpaqueRefresh rot: %v", err)
			}
			// 3. Opaque refresh token for extension
			if err := st.CreateOpaqueRefresh(OpaqueRefresh{
				TokenHash:         "hash-ext-1",
				ClientID:          clientID,
				Tenant:            tenant,
				Route:             route,
				Scope:             writeSc,
				ExpiresAt:         now.Add(time.Hour),
				AbsoluteExpiresAt: now.Add(24 * time.Hour),
				LastUsedAt:        now,
			}); err != nil {
				t.Fatalf("CreateOpaqueRefresh ext: %v", err)
			}

			// Deterministic barrier: commit scope reduction first, then release all
			// 4 credential commitment transactions simultaneously. None may commit.
			reduced := make(chan struct{})
			var wg sync.WaitGroup
			errs := make([]error, 4)

			wg.Add(4)
			go func() {
				defer wg.Done()
				<-reduced
				_, errs[0] = st.ConsumeCodeWithOpaqueRefresh("code-r14-write", clientID, tenant, route, nil)
			}()
			go func() {
				defer wg.Done()
				<-reduced
				_, errs[1] = st.RotateOpaqueRefresh("hash-rot-1", "hash-rot-2", clientID, tenant, route, writeSc, now, time.Hour)
			}()
			go func() {
				defer wg.Done()
				<-reduced
				_, errs[2] = st.ExtendOpaqueRefresh("hash-ext-1", clientID, tenant, route, writeSc, now, time.Hour)
			}()
			go func() {
				defer wg.Done()
				<-reduced
				burned, berr := st.BurnRefreshTokenAuthorized("jti-r14-jwt-write", clientID, tenant, route, writeSc)
				if berr == nil && burned {
					errs[3] = nil
				} else if berr != nil {
					errs[3] = berr
				} else {
					errs[3] = errors.New("unexpected false burn without error")
				}
			}()

			// Commit grant scope reduction removing ocliv:write before releasing barrier.
			res, err := st.SetGrantAllowedScopes(clientID, tenant, route, []string{"mcp:tools", "offline_access"})
			if err != nil {
				t.Fatalf("SetGrantAllowedScopes: %v", err)
			}
			if res.ClientID != clientID || res.PolicyRevision != 1 {
				t.Fatalf("unexpected GrantScopeMutationResult: %+v", res)
			}
			close(reduced)
			wg.Wait()

			opNames := []string{"ConsumeCodeWithOpaqueRefresh", "RotateOpaqueRefresh", "ExtendOpaqueRefresh", "BurnRefreshTokenAuthorized"}
			for i, opErr := range errs {
				if opErr == nil {
					t.Fatalf("%s unexpectedly committed privileged scope after grant scope reduction", opNames[i])
				}
				if !errors.Is(opErr, ErrInvalidGrant) {
					t.Fatalf("%s returned non-ErrInvalidGrant: %v", opNames[i], opErr)
				}
			}

			// Verify the authorization code and public refresh jti were NOT consumed/burned.
			if _, perr := st.PeekCode("code-r14-write", clientID, tenant, route); perr != nil {
				t.Fatalf("rejected ConsumeCodeWithOpaqueRefresh unexpectedly burned code: %v", perr)
			}
			if rev, rerr := st.IsTokenRevoked("jti-r14-jwt-write", tenant, route); rerr != nil || rev {
				t.Fatalf("rejected BurnRefreshTokenAuthorized unexpectedly burned jti: rev=%v err=%v", rev, rerr)
			}

			// Ordinary mcp:tools refresh burn STILL succeeds inside the transaction.
			burned, berr := st.BurnRefreshTokenAuthorized("jti-r14-jwt-mcp", clientID, tenant, route, "mcp:tools offline_access")
			if berr != nil || !burned {
				t.Fatalf("expected mcp:tools refresh burn to succeed, got (%v, %v)", burned, berr)
			}
		})
	}
}

// TestAuditR14_003_PublicationScopeReductionPermanentlyPrunesGrants verifies
// OCL-R14-003 across both SQLite and MemStore: reducing publication scopes
// permanently removes revoked scopes from existing client grants so later
// restoration of publication write capability does NOT silently reactivate
// previously removed client write authority.
func TestAuditR14_003_PublicationScopeReductionPermanentlyPrunesGrants(t *testing.T) {
	factories := []struct {
		name string
		make func(t *testing.T) Store
	}{
		{
			name: "SQLite",
			make: func(t *testing.T) Store {
				db, err := store.Open(filepath.Join(t.TempDir(), "r14-003.db"))
				if err != nil {
					t.Fatalf("store.Open: %v", err)
				}
				t.Cleanup(func() { _ = db.Close() })
				return NewSQLStore(db.SQL())
			},
		},
		{
			name: "MemStore",
			make: func(t *testing.T) Store { return NewMemStore() },
		},
	}

	for _, tc := range factories {
		t.Run(tc.name, func(t *testing.T) {
			st := tc.make(t)
			const (
				tenant   = "t-r14-003"
				route    = "route-mgmt"
				clientID = "cli-write"
			)
			now := time.Now().UTC()
			if _, err := st.SetPublicationPolicy(PublicationAuthorityPolicy{
				TenantID:      tenant,
				RouteID:       route,
				Purpose:       PurposeManagement,
				AllowedScopes: []string{"mcp:tools", "ocliv:read", "ocliv:write", "offline_access"},
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.RegisterClient(Client{ID: clientID, Tenant: tenant, Route: route, RedirectURIs: []string{"https://app.test/cb"}, CreatedAt: now}); err != nil {
				t.Fatal(err)
			}
			if err := st.CreateGrant(Grant{
				ClientID:      clientID,
				Tenant:        tenant,
				Route:         route,
				Status:        GrantActive,
				AllowedScopes: []string{"mcp:tools", "ocliv:write", "offline_access"},
				CreatedAt:     now,
				UpdatedAt:     now,
			}); err != nil {
				t.Fatal(err)
			}

			// 1. Downgrade publication policy to remove ocliv:write.
			downPol, err := st.SetPublicationPolicy(PublicationAuthorityPolicy{
				TenantID:      tenant,
				RouteID:       route,
				Purpose:       PurposeMCP,
				AllowedScopes: []string{"mcp:tools", "offline_access"},
			})
			if err != nil {
				t.Fatalf("downgrade SetPublicationPolicy: %v", err)
			}
			if len(downPol.PrunedClients) != 1 || downPol.PrunedClients[0] != clientID {
				t.Fatalf("expected pruned_clients=[%s], got %v", clientID, downPol.PrunedClients)
			}

			// 2. Restore ocliv:write on the publication policy.
			if _, err := st.SetPublicationPolicy(PublicationAuthorityPolicy{
				TenantID:      tenant,
				RouteID:       route,
				Purpose:       PurposeManagement,
				AllowedScopes: []string{"mcp:tools", "ocliv:read", "ocliv:write", "offline_access"},
			}); err != nil {
				t.Fatalf("restore SetPublicationPolicy: %v", err)
			}

			// 3. Previously pruned client MUST NOT regain ocliv:write silently!
			g, err := st.GetGrant(clientID, tenant, route)
			if err != nil {
				t.Fatalf("GetGrant: %v", err)
			}
			if ok, _ := ScopeSubset([]string{"ocliv:write"}, g.EffectiveAllowedScopes()); ok {
				t.Fatalf("latent ocliv:write survived publication scope reduction! grant=%v", g.EffectiveAllowedScopes())
			}
			if burned, berr := st.BurnRefreshTokenAuthorized("jti-latent", clientID, tenant, route, "mcp:tools ocliv:write offline_access"); berr == nil || burned {
				t.Fatalf("client silently regained ocliv:write after publication policy restoration: burned=%v err=%v", burned, berr)
			}

			// 4. Disjoint scope reduction prunes grant to NoGrantScopesSentinel
			//    (permits ZERO scopes, never falls back to DefaultGrantAllowedScopes).
			if _, err := st.SetPublicationPolicy(PublicationAuthorityPolicy{
				TenantID:      tenant,
				RouteID:       route,
				Purpose:       PurposeManagement,
				AllowedScopes: []string{"ocliv:read"},
			}); err != nil {
				t.Fatalf("disjoint SetPublicationPolicy: %v", err)
			}
			gEmpty, err := st.GetGrant(clientID, tenant, route)
			if err != nil {
				t.Fatalf("GetGrant empty: %v", err)
			}
			if len(gEmpty.EffectiveAllowedScopes()) != 0 {
				t.Fatalf("expected zero effective scopes after disjoint prune, got %v", gEmpty.EffectiveAllowedScopes())
			}
		})
	}
}

// TestAuditR14_004_StrictCorruptPublicationPolicyHandling verifies OCL-R14-004:
// empty persisted scopes, unknown purpose, invalid revision, corrupt timestamp,
// and unavailable storage all fail closed rather than falling back to defaults.
func TestAuditR14_004_StrictCorruptPublicationPolicyHandling(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "r14-004.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	st := NewSQLStore(db.SQL())
	iss, err := st.LoadIssuer()
	if err != nil {
		t.Fatalf("LoadIssuer: %v", err)
	}
	const (
		tenant = "t-r14-004"
		route  = "route-corrupt"
	)
	srv := NewServer(iss, st, tenant, route, "https://edge.test/r/route-corrupt/mcp", "https://edge.test/r/route-corrupt/oauth")

	// 1. Missing policy row -> conservative legacy MCP default.
	defPol, err := st.GetPublicationPolicy(tenant, route)
	if err != nil || defPol.Purpose != PurposeMCP || defPol.Revision != 0 {
		t.Fatalf("missing policy row should return conservative default, got (%+v, %v)", defPol, err)
	}

	// Insert a valid row first.
	if _, err := st.SetPublicationPolicy(PublicationAuthorityPolicy{
		TenantID:      tenant,
		RouteID:       route,
		Purpose:       PurposeManagement,
		AllowedScopes: []string{"mcp:tools", "ocliv:read"},
	}); err != nil {
		t.Fatal(err)
	}

	corruptCases := []struct {
		name string
		sql  string
	}{
		{"empty_scopes", `UPDATE authz_publication_policies SET allowed_scopes='' WHERE tenant_id=? AND route_id=?`},
		{"unknown_purpose", `UPDATE authz_publication_policies SET purpose='admin_super' WHERE tenant_id=? AND route_id=?`},
		{"invalid_revision", `UPDATE authz_publication_policies SET revision=0 WHERE tenant_id=? AND route_id=?`},
		{"corrupt_timestamp", `UPDATE authz_publication_policies SET updated_at='not-a-timestamp' WHERE tenant_id=? AND route_id=?`},
	}

	for _, cc := range corruptCases {
		t.Run(cc.name, func(t *testing.T) {
			// Reset to valid before each case.
			if _, err := db.SQL().Exec(
				`UPDATE authz_publication_policies SET purpose='management', allowed_scopes='mcp:tools ocliv:read', revision=2, updated_at=? WHERE tenant_id=? AND route_id=?`,
				time.Now().UTC().Format(time.RFC3339Nano), tenant, route,
			); err != nil {
				t.Fatal(err)
			}
			if _, err := db.SQL().Exec(cc.sql, tenant, route); err != nil {
				t.Fatal(err)
			}
			if _, err := st.GetPublicationPolicy(tenant, route); !errors.Is(err, ErrCorruptPublicationPolicy) {
				t.Fatalf("%s: GetPublicationPolicy got %v, want ErrCorruptPublicationPolicy", cc.name, err)
			}
			if _, err := srv.effectivePublicationPolicy(); !errors.Is(err, ErrCorruptPublicationPolicy) {
				t.Fatalf("%s: effectivePublicationPolicy fell back instead of failing closed: %v", cc.name, err)
			}
			if _, err := srv.normalizeGrantedScopes("mcp:tools"); err == nil {
				t.Fatalf("%s: normalizeGrantedScopes succeeded on corrupt policy", cc.name)
			}
		})
	}

	// Storage unavailable -> fail closed!
	_ = db.Close()
	if _, err := srv.effectivePublicationPolicy(); err == nil {
		t.Fatal("effectivePublicationPolicy fell back when storage was unavailable")
	}
	if _, err := srv.normalizeGrantedScopes("mcp:tools"); err == nil {
		t.Fatal("normalizeGrantedScopes succeeded when storage was unavailable")
	}
}
