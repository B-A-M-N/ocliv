package relay

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/store"
)

// TestFullAgentCredentialLifecycleQualification qualifies the agent API
// authentication lifecycle end to end over the real admission surfaces
// (OCL-AGENT acceptance matrix):
//
//  1. Issuance under publisher authority; raw key returned exactly once.
//  2. Correct API key on authorized route -> agent principal with grant scopes.
//  3. Missing / incorrect / cross-route / cross-tenant keys denied.
//  4. Upstream trust boundary through the real serveProxied: external
//     Authorization stripped, spoofed X-Ocliv-* metadata replaced with the
//     relay-verified principal identity.
//  5. Rotation: previous key denied, replacement allowed.
//  6. Revocation: credential, client, grant die together; admission denied.
//  7. Relay restart (DB close/reopen): valid credentials retain access.
//  8. Revoked publisher key: issuance refused (fail closed on authority).
func TestFullAgentCredentialLifecycleQualification(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "ocliv.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	tenant, routeID, ownerKey := "t-agent", "rt-agent-1", "key-agent12345678"
	_, _ = db.SQL().Exec(`INSERT INTO tenants(id, status, created_at) VALUES(?,?,?)`, tenant, "active", nowStr)
	_, _ = db.SQL().Exec(`INSERT INTO agent_keys(id, tenant_id, ed25519_public, status, created_at) VALUES(?,?,?,?,?)`, ownerKey, tenant, []byte("pub"), "active", nowStr)
	_, _ = db.SQL().Exec(
		`INSERT INTO mcp_publications(route_id, external_host, lease_id, profile, pub_name, tenant_id, owner_key_id, created_at, updated_at, verified_at, desired_enabled)
		 VALUES(?,?,NULL,?,?,?,?,?,?,?,1)`,
		routeID, "stage.example.org", "managed-oauth", "agent", tenant, ownerKey, nowStr, nowStr, nowStr,
	)

	st := authz.NewSQLStore(db.SQL())
	auth := authz.PublicationMutationAuthority{TenantID: tenant, RouteID: routeID, OwnerKeyID: ownerKey}
	baseRouteURL := "https://stage.example.org/r/" + routeID + "/mcp"
	baseIssuerURL := "https://stage.example.org/r/" + routeID + "/oauth"

	newAuthorizer := func(d *store.DB) *authz.Authorizer {
		iss, ierr := authz.NewSQLStore(d.SQL()).LoadIssuer()
		if ierr != nil {
			t.Fatalf("LoadIssuer: %v", ierr)
		}
		return authz.NewAuthorizer(iss, authz.NewSQLStore(d.SQL()))
	}
	authorizer := newAuthorizer(db)

	adm := func(authzr *authz.Authorizer, key, ten, rt string) (*authz.VerifiedPrincipal, error) {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("X-Ocliv-Upstream-Sub", "attacker-supplied")
		return authzr.AuthorizePrincipal(req, authz.ResourceIdentity{
			TenantID: ten, RouteID: rt, ResourceURL: baseRouteURL, IssuerURL: baseIssuerURL,
		})
	}

	// 1. Issuance. Raw key visible exactly once; only the digest persists.
	credID, rawKey, secretHash, err := authz.MintAgentCredential()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	created, err := st.CreateAgentCredentialAuthorized(auth, authz.AgentCredentialIssuance{
		Credential: authz.AgentCredential{ID: credID, SecretHash: secretHash, Label: "hermes", ExpiresAt: now.Add(24 * time.Hour)},
		Client:     authz.Client{ID: "cli-agent-e2e", Name: "agent:hermes", Tenant: tenant, Route: routeID, ClientMode: authz.ClientModeAgent},
	}, now)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.ID != credID {
		t.Fatalf("unexpected create result")
	}
	var storedDigest string
	if err := db.SQL().QueryRow(`SELECT secret_hash FROM authz_agent_credentials WHERE id=?`, credID).Scan(&storedDigest); err != nil {
		t.Fatalf("read digest: %v", err)
	}
	if storedDigest != authz.HashSecret(rawKey) || strings.Contains(storedDigest, rawKey) {
		t.Fatalf("digest persistence contract violated")
	}

	// 2. Correct key allowed; principal is the agent kind bound to the
	// credential's client identity, not any attacker-supplied header.
	principal, aerr := adm(authorizer, rawKey, tenant, routeID)
	if aerr != nil {
		t.Fatalf("correct key should be allowed: %v", aerr)
	}
	if principal.Kind != authz.CredentialAgent || principal.Subject != "cli-agent-e2e" {
		t.Fatalf("unexpected principal: %#v", principal)
	}
	for _, s := range principal.Scopes {
		if s == "ocliv:write" {
			t.Fatalf("agent principal must never carry management scope: %v", principal.Scopes)
		}
	}

	// 3. Missing / incorrect / cross-route / cross-tenant denials.
	if _, err := adm(authorizer, "", tenant, routeID); err == nil {
		t.Fatalf("missing key should be denied")
	}
	_, wrongKey, _, _ := authz.MintAgentCredential()
	if _, err := adm(authorizer, wrongKey, tenant, routeID); err == nil {
		t.Fatalf("incorrect key should be denied")
	}
	if _, err := adm(authorizer, rawKey, tenant, "rt-other"); err == nil {
		t.Fatalf("cross-route key should be denied")
	}
	if _, err := adm(authorizer, rawKey, "t-other", routeID); err == nil {
		t.Fatalf("cross-tenant key should be denied")
	}

	// 4. Upstream trust boundary through the REAL serveProxied (the same
	// path a live relay uses): the external agent key must never reach the
	// publisher's local MCP server, and spoofed X-Ocliv-* metadata must be
	// replaced by the relay-verified identity. The forward-test server has
	// its own DB, so seed a valid agent credential there for the
	// post-registration recheck.
	s, srvDB := newLifecycleServer(t)
	srvSt := authz.NewSQLStore(srvDB.SQL())
	srvNow := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := srvDB.SQL().Exec(`INSERT OR IGNORE INTO tenants(id, status, created_at) VALUES(?,?,?)`, tenant, "active", srvNow); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	if _, err := srvDB.SQL().Exec(`INSERT INTO agent_keys(id, tenant_id, ed25519_public, status, created_at) VALUES(?,?,?,?,?)`,
		ownerKey, tenant, []byte("pub"), "active", srvNow); err != nil {
		t.Fatalf("seed publisher key: %v", err)
	}
	if _, err := srvDB.SQL().Exec(
		`INSERT INTO mcp_publications(route_id, external_host, lease_id, profile, pub_name, tenant_id, owner_key_id, created_at, updated_at, verified_at, desired_enabled)
		 VALUES(?,?,NULL,?,?,?,?,?,?,?,1)`,
		routeID, "stage.example.org", "managed-oauth", "agent", tenant, ownerKey, srvNow, srvNow, srvNow,
	); err != nil {
		t.Fatalf("seed publication: %v", err)
	}
	bcID, _, bcHash, _ := authz.MintAgentCredential()
	if _, err := srvSt.CreateAgentCredentialAuthorized(authz.PublicationMutationAuthority{
		TenantID: tenant, RouteID: routeID, OwnerKeyID: ownerKey,
	}, authz.AgentCredentialIssuance{
		Credential: authz.AgentCredential{ID: bcID, SecretHash: bcHash, Label: "boundary", ExpiresAt: now.Add(time.Hour)},
		Client:     authz.Client{ID: "cli-agent-boundary", Name: "agent:boundary", Tenant: tenant, Route: routeID, ClientMode: authz.ClientModeAgent},
	}, time.Now().UTC()); err != nil {
		t.Fatalf("seed boundary credential: %v", err)
	}
	const leaseID = "lse-agent-e2e"
	insertLeaseRow(t, srvDB, leaseID, "ACTIVE", 1, nil)
	h := newDispatchHarness(t)
	sess := &Session{LeaseID: leaseID, Generation: 1, Yamux: h.relayYS,
		Budget: s.budgets.For(leaseID), closed: make(chan struct{})}
	insertRegistrySession(s, sess)
	tgt := &routeTarget{LeaseID: leaseID, Generation: 1,
		AccessMode: AccessModeMCPManaged, Hostname: "h-" + leaseID + ".t.example.test",
		MCPProfile: IngressMCPManaged, MCPVerified: true, ViaPathRoute: true,
		TenantID: tenant, RouteID: routeID}
	fwdReq := httptest.NewRequest(http.MethodPost, "http://"+tgt.Hostname+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	fwdReq.RequestURI = "/mcp"
	fwdReq.Header.Set("Authorization", "Bearer "+rawKey)
	fwdReq.Header.Set("X-Ocliv-Upstream-Sub", "attacker-supplied")
	fwdReq.Header.Set("X-Ocliv-Route", "spoofed-route")
	// The real path (serveRouted) strips the external bearer AFTER
	// authorizeManaged succeeds and BEFORE serveProxied — mirroring that
	// here keeps this test honest about which layer owns the strip. The
	// spoofed X-Ocliv-* metadata is NOT stripped here: the sanitizer inside
	// serveProxied must be what removes it.
	fwdReq.Header.Del("Authorization")
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serveProxied(rec, fwdReq, tgt, sess, false, false, &ManagedPrincipal{
			Subject:        "cli-agent-boundary",
			RouteID:        tgt.RouteID,
			Scopes:         []string{"mcp:tools"},
			CredentialKind: authz.CredentialAgent,
			CredentialID:   bcID,
		})
	}()
	select {
	case head := <-h.gotHead:
		if got := head.Headers["X-Ocliv-Upstream-Sub"]; got != "cli-agent-boundary" {
			t.Fatalf("agent identity not injected after sanitization: %q", got)
		}
		if _, leaked := head.Headers["Authorization"]; leaked {
			t.Fatal("raw agent key leaked upstream on a managed route")
		}
		if got := head.Headers["X-Ocliv-Route"]; got == "spoofed-route" || got == "" {
			t.Fatalf("route metadata not injected after sanitization: %q", got)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("no request head reached the wire")
	}
	<-done

	// 5. Rotation: previous key denied, replacement allowed.
	rotID, rotKey, rotHash, _ := authz.MintAgentCredential()
	if _, err := st.RotateAgentCredentialAuthorized(auth, credID, authz.AgentCredential{
		ID: rotID, SecretHash: rotHash, ExpiresAt: now.Add(24 * time.Hour),
	}, now); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := adm(authorizer, rawKey, tenant, routeID); err == nil {
		t.Fatalf("previous key must be denied after rotation")
	}
	if _, err := adm(authorizer, rotKey, tenant, routeID); err != nil {
		t.Fatalf("replacement key must be allowed: %v", err)
	}

	// 6. Revocation kills credential+client+grant; admission denied.
	if _, err := st.RevokeAgentCredentialAuthorized(auth, rotID, time.Now().UTC()); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := adm(authorizer, rotKey, tenant, routeID); err == nil {
		t.Fatalf("revoked key must be denied")
	}

	// 7. Relay restart: close/reopen the DB; a fresh valid credential
	// retains access across the restart.
	cred2ID, rawKey2, hash2, _ := authz.MintAgentCredential()
	if _, err := st.CreateAgentCredentialAuthorized(auth, authz.AgentCredentialIssuance{
		Credential: authz.AgentCredential{ID: cred2ID, SecretHash: hash2, Label: "muse", ExpiresAt: now.Add(24 * time.Hour)},
		Client:     authz.Client{ID: "cli-agent-e2e-2", Name: "agent:muse", Tenant: tenant, Route: routeID, ClientMode: authz.ClientModeAgent},
	}, now); err != nil {
		t.Fatalf("create second credential: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}
	db2, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	defer db2.Close()
	authorizer2 := newAuthorizer(db2)
	if _, err := adm(authorizer2, rawKey2, tenant, routeID); err != nil {
		t.Fatalf("valid credential must retain access after relay restart: %v", err)
	}

	// 8. Revoked publisher key: issuance must fail closed (authority check).
	_, key3, hash3, _ := authz.MintAgentCredential()
	revokedAuth := authz.PublicationMutationAuthority{TenantID: tenant, RouteID: routeID, OwnerKeyID: "key-revoked99999"}
	_, _ = db2.SQL().Exec(`INSERT INTO agent_keys(id, tenant_id, ed25519_public, status, created_at, revoked_at) VALUES(?,?,?,?,?,?)`,
		"key-revoked99999", tenant, []byte("pub"), "active", nowStr, nowStr)
	if _, err := db2.SQL().Exec(`UPDATE agent_keys SET status='revoked' WHERE id='key-revoked99999'`); err != nil {
		t.Fatalf("revoke publisher key: %v", err)
	}
	if _, err := db2.SQL().Exec(`INSERT INTO authz_agent_credentials(id, client_id, tenant_id, route_id, owner_key_id, label, secret_hash, created_at, expires_at)
	     VALUES('ak_pre', 'cli-pre', ?, ?, 'key-revoked99999', 'pre', ?, ?, ?)`,
		tenant, routeID, authz.HashSecret(key3), nowStr, now.Add(time.Hour).Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := db2.SQL().Exec(`INSERT INTO authz_clients(id, name, redirect_uris, created_at, tenant_id, route_id, client_secret_hash, client_mode, refresh_policy)
	     VALUES('cli-pre', 'agent:pre', '[]', ?, ?, ?, '', 'agent', '')`, nowStr, tenant, routeID); err != nil {
		t.Fatalf("seed client: %v", err)
	}
	if _, err := authz.NewSQLStore(db2.SQL()).RotateAgentCredentialAuthorized(revokedAuth, "ak_pre", authz.AgentCredential{
		ID: "ak_rot_revoked", SecretHash: hash3, ExpiresAt: now.Add(time.Hour),
	}, time.Now().UTC()); err == nil {
		t.Fatalf("rotation under a revoked publisher key must be denied")
	}
}
