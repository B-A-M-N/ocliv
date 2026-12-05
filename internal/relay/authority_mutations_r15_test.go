package relay

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/store"
)

// TestAuditR15_OCL005_006_007_TransactionalAuthorityMutations qualifies:
//   - OCL-R15-005: RevokeClientAuthority executes opaque refresh, grant, and
//     client revocation inside ONE SQLite transaction (rollback on failure
//     leaves zero partial-commit state).
//   - OCL-R15-006: Publication ownership, active key status, and ExpectedRev
//     are enforced inside the mutation transaction.
//   - OCL-R15-007: Typed error classification maps not-found (404), validation
//     (400), conflict (409), revoked key (403), and storage fault (500).
func TestAuditR15_OCL005_006_007_TransactionalAuthorityMutations(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "ocliv.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer db.Close()

	srv, err := New(Options{
		DB:              db,
		Namespace:       "t.example.test",
		RelayHost:       "relay.example.test",
		MCPExternalHost: "mcp.example.test",
	})
	if err != nil {
		t.Fatalf("relay.New: %v", err)
	}

	const (
		tenant   = "t-r15-mut"
		ownerKey = "key-owner-1"
		otherKey = "key-other-2"
		routeID  = "route-r15-1"
		clientID = "cli-r15-1"
	)
	enrollTestKey(t, db.SQL(), ownerKey, tenant)
	enrollTestKey(t, db.SQL(), otherKey, tenant)
	if _, err := db.SQL().Exec(
		`INSERT INTO leases(id, tenant_id, agent_key_id, hostname, label, port, access_mode, generation, status, created_at)
		 VALUES('lse-r15','t-r15-mut','key-owner-1','a.t.example.test','a',3000,?,1,'ACTIVE','2026-01-01T00:00:00Z')`,
		AccessModeMCPManaged); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().Exec(
		`INSERT INTO mcp_publications(route_id, tenant_id, owner_key_id, external_host, profile, pub_name, lease_id, created_at, updated_at)
		 VALUES(?,?,?,?,?,?,?,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`,
		routeID, tenant, ownerKey, "mcp.example.test", "ocliv-managed", "svc", "lse-r15"); err != nil {
		t.Fatal(err)
	}

	st := srv.authz.Store()
	now := time.Now().UTC()
	if err := st.RegisterClient(authz.Client{
		ID:           clientID,
		Tenant:       tenant,
		Route:        routeID,
		ClientMode:   "confidential",
		RedirectURIs: []string{"https://app.example.test/cb"},
		CreatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGrant(authz.Grant{
		ClientID:      clientID,
		Tenant:        tenant,
		Route:         routeID,
		Status:        authz.GrantActive,
		AllowedScopes: []string{"mcp:tools", "offline_access"},
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateOpaqueRefresh(authz.OpaqueRefresh{
		TokenHash:         "hash-r15-tx",
		ClientID:          clientID,
		Tenant:            tenant,
		Route:             routeID,
		Scope:             "mcp:tools offline_access",
		ExpiresAt:         now.Add(time.Hour),
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		LastUsedAt:        now,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. OCL-R15-006 + 007: Non-owner key rejected inside transaction -> 404.
	_, _, err = srv.commitPublicationPolicyMutation(tenant, otherKey, routeID, authz.PublicationAuthorityPolicy{
		Purpose:       authz.PurposeManagement,
		AllowedScopes: []string{"mcp:tools", "ocliv:read", "offline_access"},
	})
	if aerr, ok := err.(*authorityOpError); !ok || aerr.status != http.StatusNotFound {
		t.Fatalf("expected 404 for non-owner key, got %v", err)
	}

	// 2. OCL-R15-007: Validation failure -> 400 (never 500).
	_, _, err = srv.commitPublicationPolicyMutation(tenant, ownerKey, routeID, authz.PublicationAuthorityPolicy{
		Purpose:       authz.PurposeMCP,
		AllowedScopes: []string{"ocliv:write"}, // forbidden on PurposeMCP
	})
	if aerr, ok := err.(*authorityOpError); !ok || aerr.status != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid policy input, got %v", err)
	}

	// 3. OCL-R15-006 + 007: CAS ExpectedRev conflict -> 409.
	saved, _, err := srv.commitPublicationPolicyMutation(tenant, ownerKey, routeID, authz.PublicationAuthorityPolicy{
		Purpose:       authz.PurposeManagement,
		AllowedScopes: []string{"mcp:tools", "ocliv:read", "offline_access"},
	})
	if err != nil || saved.Revision != 1 {
		t.Fatalf("expected rev 1 policy commit, got saved=%+v err=%v", saved, err)
	}
	_, _, err = srv.commitPublicationPolicyMutation(tenant, ownerKey, routeID, authz.PublicationAuthorityPolicy{
		Purpose:       authz.PurposeMCP,
		AllowedScopes: []string{"mcp:tools", "offline_access"},
		Revision:      99, // stale/conflicting ExpectedRev
	})
	if aerr, ok := err.(*authorityOpError); !ok || aerr.status != http.StatusConflict {
		t.Fatalf("expected 409 for conflicting policy revision, got %v", err)
	}

	// 4. OCL-R15-005: Fault injection inside SQLite trigger on authz_clients
	//    proves RevokeClientAuthority rolls back opaque refresh + grant + client
	//    atomically (zero partial-commit state!).
	if _, err := db.SQL().Exec(`
		CREATE TRIGGER test_fail_client_revoke
		BEFORE UPDATE OF revoked_at ON authz_clients
		BEGIN
			SELECT RAISE(ABORT, 'injected client revoke fault');
		END;
	`); err != nil {
		t.Fatalf("create fault trigger: %v", err)
	}
	_, err = srv.commitClientRevocation(tenant, ownerKey, routeID, clientID)
	if aerr, ok := err.(*authorityOpError); !ok || aerr.status != http.StatusInternalServerError {
		t.Fatalf("expected 500 on injected persistence fault, got %v", err)
	}
	// Verify ZERO partial commit: opaque refresh, grant, and client must ALL remain unrevoked.
	ref, err := st.GetOpaqueRefresh("hash-r15-tx", clientID, tenant, routeID)
	if err != nil || ref.RevokedAt != nil {
		t.Fatalf("partial commit leaked! opaque refresh was revoked despite client revoke failure: ref=%+v err=%v", ref, err)
	}
	g, err := st.GetGrant(clientID, tenant, routeID)
	if err != nil || g.Status != authz.GrantActive {
		t.Fatalf("partial commit leaked! grant was revoked despite client revoke failure: g=%+v err=%v", g, err)
	}
	c, err := st.GetClient(clientID)
	if err != nil || c.RevokedAt != nil {
		t.Fatalf("client unexpectedly revoked: c=%+v err=%v", c, err)
	}

	// Drop fault trigger and verify atomic commit succeeds.
	if _, err := db.SQL().Exec(`DROP TRIGGER test_fail_client_revoke`); err != nil {
		t.Fatal(err)
	}
	res, err := srv.commitClientRevocation(tenant, ownerKey, routeID, clientID)
	if err != nil || res.Kind != AuthorityMutationClientRevoke || res.ClientID != clientID {
		t.Fatalf("commitClientRevocation failed after clearing fault: res=%+v err=%v", res, err)
	}
	ref, _ = st.GetOpaqueRefresh("hash-r15-tx", clientID, tenant, routeID)
	g, _ = st.GetGrant(clientID, tenant, routeID)
	c, _ = st.GetClient(clientID)
	if ref.RevokedAt == nil || g.Status != authz.GrantRevoked || c.RevokedAt == nil {
		t.Fatalf("expected atomic revocation of refresh+grant+client, got ref=%v g=%s c=%v", ref.RevokedAt, g.Status, c.RevokedAt)
	}

	// 5. OCL-R15-006 + 007: Revoked initiating key rejected inside tx -> 403.
	if _, err := db.SQL().Exec(`UPDATE agent_keys SET status='revoked', revoked_at='2026-01-02T00:00:00Z' WHERE id=?`, ownerKey); err != nil {
		t.Fatal(err)
	}
	_, _, err = srv.commitPublicationPolicyMutation(tenant, ownerKey, routeID, authz.PublicationAuthorityPolicy{
		Purpose:       authz.PurposeMCP,
		AllowedScopes: []string{"mcp:tools", "offline_access"},
	})
	if aerr, ok := err.(*authorityOpError); !ok || aerr.status != http.StatusForbidden {
		t.Fatalf("expected 403 for revoked initiating key, got %v", err)
	}
}
