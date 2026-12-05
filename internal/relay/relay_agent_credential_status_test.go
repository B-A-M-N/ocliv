package relay

import (
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/store"
)

// OCL-R28-017: authoritative effective status computed from durable state.
func TestEffectiveAgentCredentialStatus(t *testing.T) {
	dir := t.TempDir()
	dbPath := dir + "/ocliv.db"
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	tenant, routeID, ownerKey := "t-eff", "rt-eff", "key-eff12345678"
	_, _ = db.SQL().Exec(`INSERT INTO tenants(id, status, created_at) VALUES(?,?,?)`, tenant, "active", nowStr)
	_, _ = db.SQL().Exec(`INSERT INTO agent_keys(id, tenant_id, ed25519_public, status, created_at) VALUES(?,?,?,?,?)`, ownerKey, tenant, []byte("pub"), "active", nowStr)
	_, _ = db.SQL().Exec(
		`INSERT INTO mcp_publications(route_id, external_host, lease_id, profile, pub_name, tenant_id, owner_key_id, created_at, updated_at, verified_at, desired_enabled)
		 VALUES(?,?,NULL,?,?,?,?,?,?,?,1)`,
		routeID, "eff.example.org", "managed-oauth", "agent", tenant, ownerKey, nowStr, nowStr, nowStr,
	)

	am, err := newAuthzManager(db)
	if err != nil {
		t.Fatalf("newAuthzManager: %v", err)
	}
	s := &Server{authz: am}
	st := am.Store()
	auth := authz.PublicationMutationAuthority{TenantID: tenant, RouteID: routeID, OwnerKeyID: ownerKey}

	issue := func(t *testing.T, label string, ttl time.Duration) *authz.AgentCredential {
		t.Helper()
		credID, _, secretHash, err := authz.MintAgentCredential()
		if err != nil {
			t.Fatalf("mint: %v", err)
		}
		clientID := "cli-" + label
		created, err := st.CreateAgentCredentialAuthorized(auth, authz.AgentCredentialIssuance{
			Credential: authz.AgentCredential{ID: credID, SecretHash: secretHash, Label: label, ExpiresAt: now.Add(ttl)},
			Client:     authz.Client{ID: clientID, Name: "agent:" + label, Tenant: tenant, Route: routeID, ClientMode: authz.ClientModeAgent},
		}, now)
		if err != nil {
			t.Fatalf("create %s: %v", label, err)
		}
		return created
	}
	status := func(t *testing.T, cred *authz.AgentCredential) string {
		t.Helper()
		return s.effectiveAgentCredentialStatus(tenant, routeID, cred, time.Now().UTC())
	}

	t.Run("fresh credential is active", func(t *testing.T) {
		cred := issue(t, "active", 24*time.Hour)
		if got := status(t, cred); got != "active" {
			t.Fatalf("got %q, want active", got)
		}
	})

	t.Run("expired lifetime reports expired", func(t *testing.T) {
		// Expiry is validated at issuance; simulate by rewinding the clock.
		cred := issue(t, "expired", time.Hour)
		if got := s.effectiveAgentCredentialStatus(tenant, routeID, cred, now.Add(2*time.Hour)); got != "expired" {
			t.Fatalf("got %q, want expired", got)
		}
	})

	t.Run("revoked credential reports revoked", func(t *testing.T) {
		cred := issue(t, "revoked", 24*time.Hour)
		if _, err := st.RevokeAgentCredentialAuthorized(auth, cred.ID, time.Now().UTC()); err != nil {
			t.Fatalf("revoke: %v", err)
		}
		fresh, err := st.GetAgentCredential(cred.ID, tenant, routeID)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		if got := status(t, fresh); got != "revoked" {
			t.Fatalf("got %q, want revoked", got)
		}
	})

	t.Run("revoked agent client reports identity_revoked", func(t *testing.T) {
		cred := issue(t, "idrev", 24*time.Hour)
		if err := st.RevokeClient(cred.ClientID); err != nil {
			t.Fatalf("revoke client: %v", err)
		}
		if got := status(t, cred); got != "identity_revoked" {
			t.Fatalf("got %q, want identity_revoked", got)
		}
	})

	t.Run("non-active grant reports policy_denied", func(t *testing.T) {
		cred := issue(t, "grant", 24*time.Hour)
		if err := st.RevokeGrant(cred.ClientID, tenant, routeID); err != nil {
			t.Fatalf("revoke grant: %v", err)
		}
		if got := status(t, cred); got != "policy_denied" {
			t.Fatalf("got %q, want policy_denied", got)
		}
	})

	t.Run("active federated visitor policy reports policy_denied for non-federated grant", func(t *testing.T) {
		cred := issue(t, "pol", 24*time.Hour)
		if err := st.SetVisitorAuthPolicy(authz.VisitorAuthPolicy{
			TenantID: tenant, RouteID: routeID, Mode: authz.VisitorAuthModeFederated,
			Issuer: "https://idp.example", ClientID: "idp-client", AllowedSubjects: []string{"sub-1"}, Enabled: true, Revision: 1,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("set visitor policy: %v", err)
		}
		t.Cleanup(func() { _, _ = st.RevokeVisitorAuthPolicy(tenant, routeID) })
		if got := status(t, cred); got != "policy_denied" {
			t.Fatalf("got %q, want policy_denied", got)
		}
	})
}
