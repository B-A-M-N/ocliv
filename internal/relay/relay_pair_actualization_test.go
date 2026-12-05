package relay

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/identity"
	"github.com/B-A-M-N/ocliv/internal/lease"
	"github.com/B-A-M-N/ocliv/internal/store"
)

func setupPAIRRelayFixture(t *testing.T) (*Server, *store.DB, string, string, string) {
	t.Helper()
	db := backupTestDB(t, t.TempDir())
	srv, err := New(Options{
		DB:              db,
		Namespace:       "t.relay.test",
		RelayHost:       "relay.test",
		MCPExternalHost: "relay.test",
		MCPExternalPort: 443,
	})
	if err != nil {
		t.Fatalf("relay.New: %v", err)
	}
	ownerKey, _ := identity.Generate()
	ownerKeyID := "key-" + string(ownerKey.ID())
	tenant := "t-pair"
	routeID := "PairRoute0123456789abc"
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = db.SQL().Exec(`INSERT INTO tenants(id, status, created_at) VALUES(?, 'active', ?)`, tenant, now)
	_, _ = db.SQL().Exec(`INSERT INTO agent_keys(id, tenant_id, ed25519_public, status, created_at) VALUES(?,?,?,'active',?)`, ownerKeyID, tenant, []byte(ownerKey.Public()), now)
	_, _ = db.SQL().Exec(
		`INSERT INTO mcp_publications(route_id, tenant_id, owner_key_id, external_host, profile, pub_name, created_at, updated_at, verified_at, desired_enabled, state_generation)
		 VALUES(?, ?, ?, 'relay.test', 'managed-oauth', 'pairpub', ?, ?, ?, 1, 1)`,
		routeID, tenant, ownerKeyID, now, now, now)
	_, _ = db.SQL().Exec(
		`INSERT INTO leases(id, tenant_id, agent_key_id, hostname, label, port, access_mode, generation, token_generation, status, created_at)
		 VALUES('lse-pair', ?, ?, 'pairpub.t.relay.test', 'pairpub', 8080, 'token', 1, 0, 'ACTIVE', ?)`,
		tenant, ownerKeyID, now)
	_, _ = db.SQL().Exec(
		`INSERT INTO mcp_routes(id, tenant_id, lease_id, agent_key_id, external_host, upstream_path, auth_mode, resource_metadata_json, created_at)
		 VALUES(?, ?, 'lse-pair', ?, 'relay.test', '/mcp', 'ocliv-managed', '{}', ?)`,
		routeID, tenant, ownerKeyID, now)
	return srv, db, tenant, ownerKeyID, routeID
}

// TestPAIR007_ConsentDecisionChecksLivePublicationOwnershipInTx verifies that
// serveKeyPublicationAuthzConsentDecide enforces live publication ownership
// inside the mutation transaction and rejects revoked/non-owned publications.
func TestPAIR007_ConsentDecisionChecksLivePublicationOwnershipInTx(t *testing.T) {
	srv, db, tenant, ownerKeyID, routeID := setupPAIRRelayFixture(t)
	defer db.Close()

	st := srv.authz.Store()
	c := authz.Client{
		ID:           "cli_pair007",
		Name:         "Pair007Client",
		RedirectURIs: []string{"https://client.example.org/cb"},
		Tenant:       tenant,
		Route:        routeID,
		ClientMode:   "public",
	}
	if err := st.RegisterClient(c); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	if err := st.CreateConsent(authz.Consent{
		Challenge:     "cns_pair007_owner",
		ClientID:      c.ID,
		Tenant:        tenant,
		Route:         routeID,
		RedirectURI:   c.RedirectURIs[0],
		CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		State:         "st-7",
		Resource:      "https://relay.test/r/" + routeID + "/mcp",
		Scope:         "mcp:tools",
		ExpiresAt:     time.Now().Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("CreateConsent: %v", err)
	}

	// Wrong key ID MUST fail closed with 404.
	wWrong := httptest.NewRecorder()
	srv.serveKeyPublicationAuthzConsentDecide(wWrong, tenant, "key-not-owner", routeID, "cns_pair007_owner", true)
	if wWrong.Code != http.StatusNotFound {
		t.Fatalf("wrong owner status=%d want 404: %s", wWrong.Code, wWrong.Body.String())
	}

	// Revoking the publication before decision MUST fail closed inside the tx.
	if _, err := db.SQL().Exec(`UPDATE mcp_publications SET revoked_at=? WHERE route_id=?`, time.Now().UTC().Format(time.RFC3339Nano), routeID); err != nil {
		t.Fatalf("revoke publication: %v", err)
	}
	wRev := httptest.NewRecorder()
	srv.serveKeyPublicationAuthzConsentDecide(wRev, tenant, ownerKeyID, routeID, "cns_pair007_owner", true)
	if wRev.Code != http.StatusNotFound {
		t.Fatalf("revoked publication status=%d want 404: %s", wRev.Code, wRev.Body.String())
	}
}

// TestConsentStatusReadPollRateLimitAllowsNormalPollingAndCapsFloods verifies
// that /oauth/consent/status uses the dedicated 60/min read-poll throttle so
// normal 2-second browser polling never trips 429 while floods are still capped.
func TestConsentStatusReadPollRateLimitAllowsNormalPollingAndCapsFloods(t *testing.T) {
	srv, db := newMCPServer(t)
	priv := enrollTestKey(t, db.SQL(), "key-test", "tenant-test")
	insertMCPLeaseRow(t, db, "lse-poll", "poll.t.example.test", AccessModeMCPManaged, lease.StateActive, 1, nil)
	liveFabricatedSession(t, srv, "lse-poll", 1)
	routeID := publishRoute(t, srv, priv, "key-test", "lse-poll", "managed-oauth")

	st := srv.authz.Store()
	if err := st.CreateConsent(authz.Consent{
		Challenge:     "cns_poll_limit",
		ClientID:      "cli_poll",
		Tenant:        "tenant-test",
		Route:         routeID,
		RedirectURI:   "https://client.example.org/cb",
		CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		State:         "st-poll",
		Resource:      "https://" + srv.mcpHost + "/r/" + routeID + "/mcp",
		Scope:         "mcp:tools",
		ExpiresAt:     time.Now().Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("CreateConsent: %v", err)
	}

	// 35 polls (> PreAuthBurst) MUST all return 200 OK.
	for i := 0; i < 35; i++ {
		req := httptest.NewRequest(http.MethodGet, "https://"+srv.mcpHost+"/r/"+routeID+"/oauth/consent/status?challenge=cns_poll_limit", nil)
		req.Host = srv.mcpHost
		req.RemoteAddr = "127.0.0.1:44321"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-For", "198.51.100.77")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("poll #%d status=%d want 200: %s", i+1, rec.Code, rec.Body.String())
		}
	}

	// Flooding past 60/min MUST still trip 429 Too Many Requests.
	throttled := false
	for i := 0; i < 40; i++ {
		req := httptest.NewRequest(http.MethodGet, "https://"+srv.mcpHost+"/r/"+routeID+"/oauth/consent/status?challenge=cns_poll_limit", nil)
		req.Host = srv.mcpHost
		req.RemoteAddr = "127.0.0.1:44321"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-For", "198.51.100.77")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			throttled = true
			break
		}
	}
	if !throttled {
		t.Fatalf("expected flood of /oauth/consent/status beyond 60/min to return 429")
	}
}
