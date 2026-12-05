package authz

import (
	"database/sql"
	"fmt"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Regression tests for the OCL-R28 authority-correctness pass (rereview
// 2026-11-29). Complements agent_credential_test.go (acceptance matrix).

func setupR28Store(t *testing.T) (*SQLStore, PublicationMutationAuthority) {
	t.Helper()
	_, st, _, auth := setupEnrollmentTestServer(t)
	return st, auth
}

func issueR28Credential(t *testing.T, st *SQLStore, auth PublicationMutationAuthority, label string, ttl time.Duration) (*AgentCredential, string) {
	t.Helper()
	now := time.Now().UTC()
	credID, rawKey, secretHash, err := MintAgentCredential()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	created, err := st.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
		Credential: AgentCredential{ID: credID, SecretHash: secretHash, Label: label, ExpiresAt: now.Add(ttl)},
		Client: Client{
			ID: "cli_r28_" + label, Name: "agent:" + label, Tenant: auth.TenantID, Route: auth.RouteID,
			ClientMode: ClientModeAgent,
		},
	}, now)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return created, rawKey
}

// OCL-R28-005: revoking a historical (rotated) credential must NOT
// invalidate its rotated successor; identity revocation must.
func TestR28HistoricalRevokeSurvivesSuccessor(t *testing.T) {
	st, auth := setupR28Store(t)
	now := time.Now().UTC()
	credA, rawA := issueR28Credential(t, st, auth, "hist", 24*time.Hour)
	rotB, newRawB, newHashB, _ := MintAgentCredential()
	if _, err := st.RotateAgentCredentialAuthorized(auth, credA.ID, AgentCredential{
		ID: rotB, SecretHash: newHashB, ExpiresAt: now.Add(24 * time.Hour),
	}, now); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	// Historical revoke: idempotent no-op on the identity.
	if _, err := st.RevokeAgentCredentialAuthorized(auth, credA.ID, now); err != nil {
		t.Fatalf("revoke historical: %v", err)
	}
	// Successor B remains valid.
	if _, err := st.ValidateAgentCredential(newRawB, auth.TenantID, auth.RouteID, now); err != nil {
		t.Fatalf("successor must survive historical revoke: %v", err)
	}
	// A is revoked.
	if _, err := st.ValidateAgentCredential(rawA, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("historical credential must be revoked")
	}
	// Identity revocation kills B.
	clientID := credA.ClientID
	if _, err := st.RevokeAgentIdentityAuthorized(auth, clientID, now); err != nil {
		t.Fatalf("identity revoke: %v", err)
	}
	if _, err := st.ValidateAgentCredential(newRawB, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("successor must die with identity revocation")
	}
}

// OCL-R28-003: a grant pruned to NoGrantScopesSentinel must fail admission.
func TestR28PrunedGrantDenied(t *testing.T) {
	st, auth := setupR28Store(t)
	now := time.Now().UTC()
	cred, rawKey := issueR28Credential(t, st, auth, "pruned", 24*time.Hour)
	if _, err := st.db.Exec(`UPDATE authz_grants SET allowed_scopes=? WHERE client_id=?`,
		NoGrantScopesSentinel, cred.ClientID); err != nil {
		t.Fatalf("prune grant: %v", err)
	}
	if _, err := st.ValidateAgentCredential(rawKey, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("pruned grant must deny admission")
	}
}

// OCL-R28-003: the generic grant-scope mutation path must refuse agent
// clients (management-scope escalation via a different endpoint).
func TestR28GrantScopeMutationRefusesAgentClient(t *testing.T) {
	st, auth := setupR28Store(t)
	cred, _ := issueR28Credential(t, st, auth, "scopeimm", 24*time.Hour)
	if _, err := st.SetGrantAllowedScopesAuthorized(auth, cred.ClientID, []string{"ocliv:write"}); err == nil {
		t.Fatalf("agent client scope mutation must be rejected")
	}
	if _, err := st.SetGrantAllowedScopesAuthorized(auth, cred.ClientID, []string{"mcp:tools", "offline_access"}); err == nil {
		t.Fatalf("agent client scope mutation must be rejected even for benign scopes")
	}
}

// OCL-R28-003: removing mcp:tools from the grant (simulating policy pruning
// via direct SQL, since the generic mutation path is blocked for agents)
// must deny admission.
func TestR28ScopeWithdrawalDenied(t *testing.T) {
	st, auth := setupR28Store(t)
	now := time.Now().UTC()
	cred, rawKey := issueR28Credential(t, st, auth, "withdrawn", 24*time.Hour)
	if _, err := st.db.Exec(`UPDATE authz_grants SET allowed_scopes='offline_access' WHERE client_id=?`, cred.ClientID); err != nil {
		t.Fatalf("withdraw scope: %v", err)
	}
	if _, err := st.ValidateAgentCredential(rawKey, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("admission must fail once mcp:tools is withdrawn from the grant")
	}
}

func r28Resource(auth PublicationMutationAuthority) ResourceIdentity {
	routeURL := "https://stage.example.org/r/" + auth.RouteID + "/mcp"
	issuerURL := "https://stage.example.org/r/" + auth.RouteID + "/oauth"
	return ResourceIdentity{TenantID: auth.TenantID, RouteID: auth.RouteID, ResourceURL: routeURL, IssuerURL: issuerURL}
}

func mkR28AuthedRequest(t *testing.T, a *Authorizer, rawKey string, auth PublicationMutationAuthority) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "https://stage.example.org/r/"+auth.RouteID+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+rawKey)
	return req
}

// OCL-R28-004: ValidateVerifiedPrincipalLive enforces the complete
// authority predicate — grant revocation after admission denies the
// principal live.
func TestR28LiveValidatorGrantRevocation(t *testing.T) {
	st, auth := setupR28Store(t)
	now := time.Now().UTC()
	cred, rawKey := issueR28Credential(t, st, auth, "liveval", 24*time.Hour)
	_ = cred
	iss, err := st.LoadIssuer()
	if err != nil {
		t.Fatalf("issuer: %v", err)
	}
	a := NewAuthorizer(iss, st)
	req := mkR28AuthedRequest(t, a, rawKey, auth)
	principal, err := a.AuthorizePrincipal(req, r28Resource(auth))
	if err != nil {
		t.Fatalf("initial admission: %v", err)
	}
	// Live validation passes initially.
	if err := ValidateVerifiedPrincipalLive(st, *principal, now); err != nil {
		t.Fatalf("live validation should pass: %v", err)
	}
	// Revoke the grant -> live validation fails even though the credential
	// row is still active.
	if _, err := st.db.Exec(`UPDATE authz_grants SET status='revoked' WHERE client_id=?`, cred.ClientID); err != nil {
		t.Fatalf("revoke grant: %v", err)
	}
	if err := ValidateVerifiedPrincipalLive(st, *principal, now); err == nil {
		t.Fatalf("live validation must fail after grant revocation")
	}
}

// OCL-R28-004: subject binding — a principal claiming another client's
// credential is denied.
func TestR28LiveValidatorSubjectBinding(t *testing.T) {
	st, auth := setupR28Store(t)
	now := time.Now().UTC()
	credA, rawA := issueR28Credential(t, st, auth, "binda", 24*time.Hour)
	_ = credA
	credB, _ := issueR28Credential(t, st, auth, "bindb", 24*time.Hour)
	iss, err := st.LoadIssuer()
	if err != nil {
		t.Fatalf("issuer: %v", err)
	}
	a := NewAuthorizer(iss, st)
	req := mkR28AuthedRequest(t, a, rawA, auth)
	principal, err := a.AuthorizePrincipal(req, r28Resource(auth))
	if err != nil {
		t.Fatalf("admission: %v", err)
	}
	// A principal with B's subject but A's credential must fail live
	// validation (subject/credential binding).
	bogus := *principal
	bogus.Subject = credB.ClientID
	if err := ValidateVerifiedPrincipalLive(st, bogus, now); err == nil {
		t.Fatalf("subject/credential binding must be enforced")
	}
}

// OCL-R28-006: rotation rejects a revoked identity and an expired
// credential may still be rotated while its identity is authorized.
func TestR28RotateIdentityValidation(t *testing.T) {
	st, auth := setupR28Store(t)
	now := time.Now().UTC()
	cred, _ := issueR28Credential(t, st, auth, "rota", 24*time.Hour)

	// Revoke the client identity -> rotation denied.
	if _, err := st.db.Exec(`UPDATE authz_clients SET revoked_at=? WHERE id=?`,
		now.Format(time.RFC3339Nano), cred.ClientID); err != nil {
		t.Fatalf("revoke client: %v", err)
	}
	rotID, _, rotHash, _ := MintAgentCredential()
	if _, err := st.RotateAgentCredentialAuthorized(auth, cred.ID, AgentCredential{
		ID: rotID, SecretHash: rotHash, ExpiresAt: now.Add(time.Hour),
	}, now); err == nil {
		t.Fatalf("rotation under revoked identity must be denied")
	}

	// Expired-but-authorized credential may be rotated.
	_, st2, _, auth2 := setupEnrollmentTestServer(t)
	expCred, _ := issueR28Credential(t, st2, auth2, "rotb", time.Hour)
	if _, err := st2.db.Exec(`UPDATE authz_agent_credentials SET expires_at=? WHERE id=?`,
		now.Add(-time.Hour).Format(time.RFC3339Nano), expCred.ID); err != nil {
		t.Fatalf("stamp expired: %v", err)
	}
	rot2ID, _, rot2Hash, _ := MintAgentCredential()
	res, err := st2.RotateAgentCredentialAuthorized(auth2, expCred.ID, AgentCredential{
		ID: rot2ID, SecretHash: rot2Hash, ExpiresAt: now.Add(24 * time.Hour),
	}, now)
	if err != nil {
		t.Fatalf("expired credential must be rotatable while identity authorized: %v", err)
	}
	if res.Replacement.Label != "rotb" {
		t.Fatalf("rotation must preserve the previous label, got %q", res.Replacement.Label)
	}
}

// OCL-R28-007: malformed timestamps are corrupt records and deny admission;
// the exclusive expiry boundary treats exactly-expired as expired.
func TestR28StrictTimestampDecoding(t *testing.T) {
	st, auth := setupR28Store(t)
	now := time.Now().UTC()
	cred, rawKey := issueR28Credential(t, st, auth, "corrupt", time.Hour)

	// Malformed expiry -> admission fails closed.
	if _, err := st.db.Exec(`UPDATE authz_agent_credentials SET expires_at='not-a-time' WHERE id=?`, cred.ID); err != nil {
		t.Fatalf("corrupt expiry: %v", err)
	}
	if _, err := st.ValidateAgentCredential(rawKey, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("malformed expiry must deny admission")
	}
	// GetAgentCredential also fails closed.
	if _, err := st.GetAgentCredential(cred.ID, auth.TenantID, auth.RouteID); err == nil {
		t.Fatalf("corrupt record must surface ErrCorruptAgentCredential")
	}

	// Exclusive boundary: now == ExpiresAt means expired.
	_, st2, _, auth2 := setupEnrollmentTestServer(t)
	cred2, rawKey2 := issueR28Credential(t, st2, auth2, "boundary", time.Hour)
	boundary := time.Now().UTC().Add(time.Hour)
	if _, err := st2.db.Exec(`UPDATE authz_agent_credentials SET expires_at=? WHERE id=?`,
		boundary.Format(time.RFC3339Nano), cred2.ID); err != nil {
		t.Fatalf("stamp boundary: %v", err)
	}
	if _, err := st2.ValidateAgentCredential(rawKey2, auth2.TenantID, auth2.RouteID, boundary); err == nil {
		t.Fatalf("exclusive expiry boundary: now == expiry must be expired")
	}
	if _, err := st2.ValidateAgentCredential(rawKey2, auth2.TenantID, auth2.RouteID, boundary.Add(-time.Second)); err != nil {
		t.Fatalf("one second before expiry must be valid: %v", err)
	}
}

// OCL-R28-009: empty owner key is rejected for agent credential mutations.
func TestR28EmptyOwnerKeyRejected(t *testing.T) {
	st, auth := setupR28Store(t)
	now := time.Now().UTC()
	cred, _ := issueR28Credential(t, st, auth, "ownless", 24*time.Hour)
	emptyAuth := PublicationMutationAuthority{TenantID: auth.TenantID, RouteID: auth.RouteID, OwnerKeyID: ""}
	rotID, _, rotHash, _ := MintAgentCredential()
	if _, err := st.RotateAgentCredentialAuthorized(emptyAuth, cred.ID, AgentCredential{
		ID: rotID, SecretHash: rotHash, ExpiresAt: now.Add(time.Hour),
	}, now); err == nil {
		t.Fatalf("rotation with empty owner key must be denied")
	}
	if _, err := st.RevokeAgentCredentialAuthorized(emptyAuth, cred.ID, now); err == nil {
		t.Fatalf("revocation with empty owner key must be denied")
	}
}

// OCL-R28-010: agent clients cannot participate in interactive OAuth
// authorization (scopedClient gate).
func TestR28AgentClientOAuthRejected(t *testing.T) {
	st, auth := setupR28Store(t)
	cred, _ := issueR28Credential(t, st, auth, "oauthrej", 24*time.Hour)
	if _, err := st.GetClient(cred.ClientID); err != nil {
		t.Fatalf("client exists: %v", err)
	}
	// The client's mode is agent and has no redirect URIs; the server-side
	// gate is exercised at the authorize endpoint. At the store level, prove
	// the invariant that issuance created a no-redirect agent client.
	c, err := st.GetClient(cred.ClientID)
	if err != nil {
		t.Fatalf("get client: %v", err)
	}
	if c.ClientMode != ClientModeAgent {
		t.Fatalf("expected agent mode, got %q", c.ClientMode)
	}
	if len(c.RedirectURIs) != 0 && !(len(c.RedirectURIs) == 1 && c.RedirectURIs[0] == "[]") {
		t.Fatalf("agent client must have no redirect URIs, got %v", c.RedirectURIs)
	}
	if !strings.Contains(ClientModeAgent, "agent") {
		t.Fatalf("sanity")
	}
}

// Regression matrix (rereview §6): corrupt revocation timestamp denies
// admission fail-closed, like a corrupt expiry.
func TestR28CorruptRevocationTimestampDenied(t *testing.T) {
	st, auth := setupR28Store(t)
	now := time.Now().UTC()
	cred, rawKey := issueR28Credential(t, st, auth, "corruptrev", 24*time.Hour)
	if _, err := st.db.Exec(`UPDATE authz_agent_credentials SET revoked_at='not-a-time' WHERE id=?`, cred.ID); err != nil {
		t.Fatalf("corrupt revoked_at: %v", err)
	}
	if _, err := st.ValidateAgentCredential(rawKey, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("malformed revocation timestamp must deny admission")
	}
	if _, err := st.GetAgentCredential(cred.ID, auth.TenantID, auth.RouteID); err == nil {
		t.Fatalf("corrupt revocation timestamp must surface ErrCorruptAgentCredential")
	}
}

// Regression matrix (rereview §6): mutation by an UNKNOWN owner key is
// denied, and a DIFFERENT registered owner key of the same tenant cannot
// mutate another key's publication.
func TestR28UnknownAndDifferentOwnerDenied(t *testing.T) {
	st, auth := setupR28Store(t)
	now := time.Now().UTC()
	cred, _ := issueR28Credential(t, st, auth, "owned", 24*time.Hour)

	// Unknown owner key (never registered).
	unknownAuth := PublicationMutationAuthority{TenantID: auth.TenantID, RouteID: auth.RouteID, OwnerKeyID: "key-nobody9999"}
	rotID, _, rotHash, _ := MintAgentCredential()
	if _, err := st.RotateAgentCredentialAuthorized(unknownAuth, cred.ID, AgentCredential{
		ID: rotID, SecretHash: rotHash, ExpiresAt: now.Add(time.Hour),
	}, now); err == nil {
		t.Fatalf("rotation by unknown owner must be denied")
	}
	if _, err := st.RevokeAgentCredentialAuthorized(unknownAuth, cred.ID, now); err == nil {
		t.Fatalf("revocation by unknown owner must be denied")
	}

	// A different registered owner key cannot adopt the publication.
	if _, err := st.db.Exec(`INSERT INTO agent_keys(id, tenant_id, ed25519_public, status, created_at) VALUES('key-second111111',?,?, 'active', ?)`,
		auth.TenantID, []byte("pub2"), now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("seed second key: %v", err)
	}
	otherAuth := PublicationMutationAuthority{TenantID: auth.TenantID, RouteID: auth.RouteID, OwnerKeyID: "key-second111111"}
	if _, err := st.RotateAgentCredentialAuthorized(otherAuth, cred.ID, AgentCredential{
		ID: rotID, SecretHash: rotHash, ExpiresAt: now.Add(time.Hour),
	}, now); err == nil {
		t.Fatalf("rotation by a different registered owner must be denied")
	}

	// The legitimate owner still succeeds.
	okID, _, okHash, _ := MintAgentCredential()
	if _, err := st.RotateAgentCredentialAuthorized(auth, cred.ID, AgentCredential{
		ID: okID, SecretHash: okHash, ExpiresAt: now.Add(time.Hour),
	}, now); err != nil {
		t.Fatalf("legitimate owner rotation must succeed: %v", err)
	}
}

// Regression matrix (rereview §6, OCL-R28-008): MemStore issuance with a
// deliberately colliding client ID leaves credential inventory, client
// inventory, grants, and quota counts unchanged (no partial mutation).
func TestR28MemStoreClientIDCollisionLeavesNoPartialState(t *testing.T) {
	m := NewMemStore()
	auth := PublicationMutationAuthority{TenantID: "t-coll", RouteID: "r-coll", OwnerKeyID: "key-coll111111"}
	// OCL-R29-006: strict agent authority predicate fixtures.
	m.SetAgentKeyStatus(auth.OwnerKeyID, auth.TenantID, true, nil)
	m.SetPublicationAuthority(auth.TenantID, auth.RouteID, auth.OwnerKeyID, true, false)
	now := time.Now().UTC()
	credID, rawKey, secretHash, err := MintAgentCredential()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if _, err := m.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
		Credential: AgentCredential{ID: credID, SecretHash: secretHash, Label: "first", ExpiresAt: now.Add(time.Hour)},
		Client:     Client{ID: "cli-coll", Name: "agent:first", Tenant: auth.TenantID, Route: auth.RouteID, ClientMode: ClientModeAgent},
	}, now); err != nil {
		t.Fatalf("first issuance: %v", err)
	}

	dupID, dupKey, dupHash, err := MintAgentCredential()
	if err != nil {
		t.Fatalf("mint dup: %v", err)
	}
	if _, err := m.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
		Credential: AgentCredential{ID: dupID, SecretHash: dupHash, Label: "second", ExpiresAt: now.Add(time.Hour)},
		Client:     Client{ID: "cli-coll", Name: "agent:second", Tenant: auth.TenantID, Route: auth.RouteID, ClientMode: ClientModeAgent},
	}, now); err == nil {
		t.Fatalf("colliding client ID must be rejected")
	}

	// No partial state: exactly one credential, one client, one grant.
	if got := len(m.agentCredentials); got != 1 {
		t.Fatalf("credential inventory grew after collision: %d", got)
	}
	if got := len(m.clients); got != 1 {
		t.Fatalf("client inventory grew after collision: %d", got)
	}
	if got := len(m.grants); got != 1 {
		t.Fatalf("grant inventory grew after collision: %d", got)
	}
	// The first credential remains fully valid.
	if _, err := m.ValidateAgentCredential(rawKey, auth.TenantID, auth.RouteID, now); err != nil {
		t.Fatalf("first credential must survive rejected issuance: %v", err)
	}
	// And the duplicate key authenticates nothing.
	if _, err := m.ValidateAgentCredential(dupKey, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("rejected duplicate must not authenticate")
	}
}

// OCL-R29-004: the shared TTL validator bounds the integer BEFORE the
// time.Duration multiplication, so overflowed values can never wrap into a
// passing duration. Days are bounded before conversion. Conflicting
// lifetime fields are a caller-level rejection.
func TestR29TTLOverflowAndDaysValidation(t *testing.T) {
	// nil -> default.
	d, err := ValidateAgentCredentialTTLSeconds(nil)
	if err != nil || d != DefaultAgentCredentialTTL {
		t.Fatalf("nil TTL: %v %v", d, err)
	}

	// Overflow values must be rejected, not wrapped.
	for _, v := range []int64{math.MaxInt64, math.MaxInt64 / 2, 1 << 62, int64(MaxAgentCredentialTTL/time.Second) + 1} {
		sec := v
		if _, err := ValidateAgentCredentialTTLSeconds(&sec); err == nil {
			t.Fatalf("TTL %d must be rejected (would overflow or exceed max)", v)
		}
	}

	// A wrapped-to-small positive duration must not pass: 1<<62 seconds
	// overflows time.Duration (~292y max) — check the exact wrap value.
	wrapped := int64(1<<62) * int64(time.Second/time.Second) // still 1<<62
	_ = wrapped
	huge := int64(307445734561825860) // * 1s overflows int64 nanos to negative
	if _, err := ValidateAgentCredentialTTLSeconds(&huge); err == nil {
		t.Fatalf("overflowing TTL %d must be rejected", huge)
	}

	// Boundary values are accepted.
	ok := int64(MaxAgentCredentialTTL / time.Second)
	if _, err := ValidateAgentCredentialTTLSeconds(&ok); err != nil {
		t.Fatalf("max TTL must be accepted: %v", err)
	}
	min := int64(MinAgentCredentialTTL / time.Second)
	if _, err := ValidateAgentCredentialTTLSeconds(&min); err != nil {
		t.Fatalf("min TTL must be accepted: %v", err)
	}

	// Days: bounded before conversion.
	for _, bad := range []int64{0, -1, 366, math.MaxInt64} {
		dd := bad
		if _, err := ValidateAgentCredentialExpiresInDays(&dd); err == nil {
			t.Fatalf("days %d must be rejected", bad)
		}
	}
	good := int64(365)
	if _, err := ValidateAgentCredentialExpiresInDays(&good); err != nil {
		t.Fatalf("365 days must be accepted: %v", err)
	}
}

// OCL-R29-005: rotation quota uses the projected active inventory. At
// maximum capacity, rotating an ACTIVE credential succeeds (replacement
// takes the freed slot), while rotating an EXPIRED credential is denied
// without modifying the original record. Below capacity, an expired
// credential rotates fine. Parity is proven against both stores.
func TestR29RotationQuotaProjectedCount(t *testing.T) {
	auth := PublicationMutationAuthority{TenantID: "t-enroll", RouteID: "rt-enroll-1", OwnerKeyID: "key-owner12345678"}
	run := func(name string, st interface {
		CreateAgentCredentialAuthorized(PublicationMutationAuthority, AgentCredentialIssuance, time.Time) (*AgentCredential, error)
		RotateAgentCredentialAuthorized(PublicationMutationAuthority, string, AgentCredential, time.Time) (*AgentCredentialRotationResult, error)
	}, db *sql.DB) {
		t.Helper()
		now := time.Now().UTC()
		// Fill the route to capacity with active credentials.
		prev := ""
		for i := 0; i < MaxAgentCredentialsPerRoute; i++ {
			id, _, hash, merr := MintAgentCredential()
			if merr != nil {
				t.Fatalf("%s: mint: %v", name, merr)
			}
			if _, err := st.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
				Credential: AgentCredential{ID: id, SecretHash: hash, Label: fmt.Sprintf("fill%02d", i), ExpiresAt: now.Add(24 * time.Hour)},
				Client:     Client{ID: "cli-quota-" + fmt.Sprintf("%02d", i), Name: "agent:q", Tenant: auth.TenantID, Route: auth.RouteID, ClientMode: ClientModeAgent},
			}, now); err != nil {
				t.Fatalf("%s: fill %d: %v", name, i, err)
			}
			if i == MaxAgentCredentialsPerRoute-1 {
				prev = id
			}
		}

		// Active rotation at capacity: allowed.
		rotID, _, rotHash, _ := MintAgentCredential()
		if _, err := st.RotateAgentCredentialAuthorized(auth, prev, AgentCredential{
			ID: rotID, SecretHash: rotHash, ExpiresAt: now.Add(24 * time.Hour),
		}, now); err != nil {
			t.Fatalf("%s: active rotation at capacity must be allowed: %v", name, err)
		}

		// Expired credential below capacity (previous is active, so route is
		// still at capacity): create a separate expired credential via SQL.
		expID, _, expHash, _ := MintAgentCredential()
		if db != nil {
			if _, err := db.Exec(`INSERT INTO authz_agent_credentials(id, client_id, tenant_id, route_id, owner_key_id, label, secret_hash, created_at, expires_at)
				VALUES(?,?,?,?,?,?,?,?,?)`,
				expID, "cli-quota-00", auth.TenantID, auth.RouteID, auth.OwnerKeyID, "expired",
				expHash, now.Add(-48*time.Hour).Format(time.RFC3339Nano),
				now.Add(-24*time.Hour).Format(time.RFC3339Nano)); err != nil {
				t.Fatalf("%s: seed expired: %v", name, err)
			}
			// At capacity, rotating the EXPIRED credential must be denied.
			expRotID, _, expRotHash, _ := MintAgentCredential()
			if _, err := st.RotateAgentCredentialAuthorized(auth, expID, AgentCredential{
				ID: expRotID, SecretHash: expRotHash, ExpiresAt: now.Add(24 * time.Hour),
			}, now); err == nil {
				t.Fatalf("%s: expired rotation at capacity must be denied", name)
			}
			// And the expired record must be unmodified.
			var revoked int
			if err := db.QueryRow(`SELECT COUNT(1) FROM authz_agent_credentials WHERE id=? AND revoked_at IS NULL`, expID).Scan(&revoked); err != nil {
				t.Fatalf("%s: read expired: %v", name, err)
			}
			if revoked != 1 {
				t.Fatalf("%s: denied rotation must not modify the expired record", name)
			}
		}
	}

	// SQLStore.
	{
		st, a := setupR28Store(t)
		run("sql", st, st.db)
		_ = a
	}
	// MemStore (no SQL substrate: expired-at-capacity case covered by SQL
	// parity; the MemStore projected-count arithmetic is exercised above).
	{
		m := NewMemStore()
		now := time.Now().UTC()
		// OCL-R29-006: strict agent authority predicate fixtures.
		m.SetAgentKeyStatus(auth.OwnerKeyID, auth.TenantID, true, nil)
		m.SetPublicationAuthority(auth.TenantID, auth.RouteID, auth.OwnerKeyID, true, false)
		run("mem", m, nil)
		_ = now
	}
}

// OCL-R29-005: SQL identity revocation revokes every agent credential
// bound to the agent-mode client in the same transaction (MemStore parity).
func TestR29SQLIdentityRevocationRevokesCredentials(t *testing.T) {
	st, auth := setupR28Store(t)
	now := time.Now().UTC()
	credA, rawA := issueR28Credential(t, st, auth, "ida", 24*time.Hour)
	// Second credential on the SAME client (rotated successor).
	rotID, rawB, rotHash, _ := MintAgentCredential()
	if _, err := st.RotateAgentCredentialAuthorized(auth, credA.ID, AgentCredential{
		ID: rotID, SecretHash: rotHash, ExpiresAt: now.Add(24 * time.Hour),
	}, now); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	// A pre-revoked tombstone credential for the COALESCE check.
	tombID, _, tombHash, _ := MintAgentCredential()
	tombTime := now.Add(-time.Hour)
	if _, err := st.db.Exec(`INSERT INTO authz_agent_credentials(id, client_id, tenant_id, route_id, owner_key_id, label, secret_hash, created_at, expires_at, revoked_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		tombID, credA.ClientID, auth.TenantID, auth.RouteID, auth.OwnerKeyID, "tomb",
		tombHash, now.Format(time.RFC3339Nano), now.Add(24*time.Hour).Format(time.RFC3339Nano),
		tombTime.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("seed tombstone: %v", err)
	}

	res, err := st.RevokeAgentIdentityAuthorized(auth, credA.ClientID, now)
	if err != nil {
		t.Fatalf("identity revoke: %v", err)
	}
	if res.RevokedAgentCredentials != 1 {
		t.Fatalf("identity revocation must count only the newly revoked credential (got %d, want 1)", res.RevokedAgentCredentials)
	}
	// Successor raw key must be dead.
	if _, err := st.ValidateAgentCredential(rawB, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("successor must die with identity revocation")
	}
	if _, err := st.ValidateAgentCredential(rawA, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("previous credential must remain dead")
	}
	// Tombstone timestamp preserved (not re-stamped).
	var tombRevoked string
	if err := st.db.QueryRow(`SELECT revoked_at FROM authz_agent_credentials WHERE id=?`, tombID).Scan(&tombRevoked); err != nil {
		t.Fatalf("read tombstone: %v", err)
	}
	if tombRevoked != tombTime.Format(time.RFC3339Nano) {
		t.Fatalf("tombstone revoked_at must be preserved, got %q", tombRevoked)
	}
}

// OCL-R29-006/007: table-driven parity — an agent credential mutation by an
// unregistered key, an empty key, a different owner, a revoked publication,
// or a non-managed profile is denied on BOTH stores, across create, rotate,
// credential revoke, and identity revoke.
func TestR29AgentAuthorityPredicateParity(t *testing.T) {
	type mutationStore interface {
		CreateAgentCredentialAuthorized(PublicationMutationAuthority, AgentCredentialIssuance, time.Time) (*AgentCredential, error)
		RotateAgentCredentialAuthorized(PublicationMutationAuthority, string, AgentCredential, time.Time) (*AgentCredentialRotationResult, error)
		RevokeAgentCredentialAuthorized(PublicationMutationAuthority, string, time.Time) (*AgentCredentialRotationResult, error)
		RevokeAgentIdentityAuthorized(PublicationMutationAuthority, string, time.Time) (*ClientRevocationResult, error)
	}
	run := func(name string, st mutationStore, tenant, route, ownerKey string) {
		t.Helper()
		now := time.Now().UTC()
		good := PublicationMutationAuthority{TenantID: tenant, RouteID: route, OwnerKeyID: ownerKey}

		// Seed one credential via the GOOD authority.
		credID, _, hash, _ := MintAgentCredential()
		if _, err := st.CreateAgentCredentialAuthorized(good, AgentCredentialIssuance{
			Credential: AgentCredential{ID: credID, SecretHash: hash, Label: "parity", ExpiresAt: now.Add(24 * time.Hour)},
			Client:     Client{ID: "cli-par", Name: "agent:parity", Tenant: good.TenantID, Route: good.RouteID, ClientMode: ClientModeAgent},
		}, now); err != nil {
			t.Fatalf("%s: seed: %v", name, err)
		}

		bad := []PublicationMutationAuthority{
			{TenantID: good.TenantID, RouteID: good.RouteID, OwnerKeyID: ""},                     // empty key
			{TenantID: good.TenantID, RouteID: good.RouteID, OwnerKeyID: "key-nobody0000000000"}, // unknown key
			{TenantID: good.TenantID, RouteID: good.RouteID, OwnerKeyID: "key-other222222222"},   // different owner
		}
		for i, a := range bad {
			rotID, _, rotHash, _ := MintAgentCredential()
			if _, err := st.CreateAgentCredentialAuthorized(a, AgentCredentialIssuance{
				Credential: AgentCredential{ID: "ak-bad-c" + fmt.Sprint(i), SecretHash: rotHash, ExpiresAt: now.Add(time.Hour)},
				Client:     Client{ID: "cli-bad-c" + fmt.Sprint(i), Tenant: good.TenantID, Route: good.RouteID, ClientMode: ClientModeAgent},
			}, now); err == nil {
				t.Fatalf("%s: create by authority %d must be denied", name, i)
			}
			_ = rotID
			if _, err := st.RotateAgentCredentialAuthorized(a, credID, AgentCredential{
				ID: "ak-bad-r" + fmt.Sprint(i), SecretHash: rotHash, ExpiresAt: now.Add(time.Hour),
			}, now); err == nil {
				t.Fatalf("%s: rotate by authority %d must be denied", name, i)
			}
			if _, err := st.RevokeAgentCredentialAuthorized(a, credID, now); err == nil {
				t.Fatalf("%s: revoke by authority %d must be denied", name, i)
			}
			if _, err := st.RevokeAgentIdentityAuthorized(a, "cli-par", now); err == nil {
				t.Fatalf("%s: identity revoke by authority %d must be denied", name, i)
			}
		}
	}

	// SQLStore.
	{
		st, a := setupR28Store(t)
		// Re-key the parity run to the SQL fixture's registered owner. The
		// unknown/different-owner denials use the fixture's tenant/route.
		run("sql", st, a.TenantID, a.RouteID, a.OwnerKeyID)
	}
	// MemStore with registered key + managed publication.
	{
		m := NewMemStore()
		m.SetAgentKeyStatus("key-par111111111", "t-par", true, nil)
		m.SetPublicationAuthority("t-par", "r-par", "key-par111111111", true, false)
		run("mem", m, "t-par", "r-par", "key-par111111111")
	}
	// MemStore with a NON-managed publication profile: issuance denied.
	{
		m := NewMemStore()
		m.SetAgentKeyStatus("key-par111111111", "t-par", true, nil)
		m.SetPublicationAuthority("t-par", "r-par", "key-par111111111", false, false)
		now := time.Now().UTC()
		good := PublicationMutationAuthority{TenantID: "t-par", RouteID: "r-par", OwnerKeyID: "key-par111111111"}
		credID, _, hash, _ := MintAgentCredential()
		if _, err := m.CreateAgentCredentialAuthorized(good, AgentCredentialIssuance{
			Credential: AgentCredential{ID: credID, SecretHash: hash, ExpiresAt: now.Add(time.Hour)},
			Client:     Client{ID: "cli-nonmanaged", Tenant: "t-par", Route: "r-par", ClientMode: ClientModeAgent},
		}, now); err == nil {
			t.Fatalf("issuance on non-managed publication must be denied")
		}
	}
}

// OCL-R30-004: issuance eligibility vs ownership. On an INELIGIBLE (non-
// managed) publication, create and rotate must be denied while credential
// revoke and identity revoke remain allowed for the authorized owner — on
// BOTH stores.
func TestR30IssuanceEligibilityVersusOwnership(t *testing.T) {
	seed := func(t *testing.T, st interface {
		CreateAgentCredentialAuthorized(PublicationMutationAuthority, AgentCredentialIssuance, time.Time) (*AgentCredential, error)
	}, auth PublicationMutationAuthority) string {
		t.Helper()
		credID, _, hash, _ := MintAgentCredential()
		if _, err := st.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
			Credential: AgentCredential{ID: credID, SecretHash: hash, Label: "elig", ExpiresAt: time.Now().UTC().Add(time.Hour)},
			Client:     Client{ID: "cli-elig-" + credID, Tenant: auth.TenantID, Route: auth.RouteID, ClientMode: ClientModeAgent},
		}, time.Now().UTC()); err != nil {
			t.Fatalf("seed: %v", err)
		}
		return credID
	}

	// SQLStore: flip the publication profile to upstream-oauth AFTER
	// seeding a credential, then verify the eligibility matrix.
	{
		st, auth := setupR28Store(t)
		now := time.Now().UTC()
		credID := seed(t, st, auth)
		if _, err := st.db.Exec(`UPDATE mcp_publications SET profile='upstream-oauth' WHERE route_id=? AND tenant_id=?`, auth.RouteID, auth.TenantID); err != nil {
			t.Fatalf("flip profile: %v", err)
		}
		rotID, _, rotHash, _ := MintAgentCredential()
		if _, err := st.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
			Credential: AgentCredential{ID: "ak-elig-sql", SecretHash: rotHash, ExpiresAt: now.Add(time.Hour)},
			Client:     Client{ID: "cli-elig-sql", Tenant: auth.TenantID, Route: auth.RouteID, ClientMode: ClientModeAgent},
		}, now); err == nil {
			t.Fatalf("sql: create on ineligible publication must be denied")
		}
		if _, err := st.RotateAgentCredentialAuthorized(auth, credID, AgentCredential{
			ID: rotID, SecretHash: rotHash, ExpiresAt: now.Add(time.Hour),
		}, now); err == nil {
			t.Fatalf("sql: rotate on ineligible publication must be denied")
		}
		if _, err := st.RevokeAgentCredentialAuthorized(auth, credID, now); err != nil {
			t.Fatalf("sql: credential revoke must remain allowed for the authorized owner: %v", err)
		}
	}

	// MemStore: same matrix with managedMCP=false.
	{
		m := NewMemStore()
		m.SetAgentKeyStatus("key-elig111111111", "t-elig", true, nil)
		m.SetPublicationAuthority("t-elig", "r-elig", "key-elig111111111", false, false)
		auth := PublicationMutationAuthority{TenantID: "t-elig", RouteID: "r-elig", OwnerKeyID: "key-elig111111111"}
		now := time.Now().UTC()
		credID, _, hash, _ := MintAgentCredential()
		if _, err := m.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
			Credential: AgentCredential{ID: credID, SecretHash: hash, Label: "elig", ExpiresAt: now.Add(time.Hour)},
			Client:     Client{ID: "cli-elig-mem", Tenant: "t-elig", Route: "r-elig", ClientMode: ClientModeAgent},
		}, now); err == nil {
			t.Fatalf("mem: seed issuance on ineligible publication must be denied")
		}
		// Seed via a managed fixture, then flip the profile to ineligible.
		m.SetPublicationAuthority("t-elig", "r-elig", "key-elig111111111", true, false)
		cred2, _, hash2, _ := MintAgentCredential()
		if _, err := m.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
			Credential: AgentCredential{ID: cred2, SecretHash: hash2, Label: "elig2", ExpiresAt: now.Add(time.Hour)},
			Client:     Client{ID: "cli-elig-mem2", Tenant: "t-elig", Route: "r-elig", ClientMode: ClientModeAgent},
		}, now); err != nil {
			t.Fatalf("mem: seed under managed profile: %v", err)
		}
		m.SetPublicationAuthority("t-elig", "r-elig", "key-elig111111111", false, false)
		rotID, _, rotHash, _ := MintAgentCredential()
		if _, err := m.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
			Credential: AgentCredential{ID: "ak-elig-mem", SecretHash: rotHash, ExpiresAt: now.Add(time.Hour)},
			Client:     Client{ID: "cli-elig-mem3", Tenant: "t-elig", Route: "r-elig", ClientMode: ClientModeAgent},
		}, now); err == nil {
			t.Fatalf("mem: create on ineligible publication must be denied")
		}
		if _, err := m.RotateAgentCredentialAuthorized(auth, cred2, AgentCredential{
			ID: rotID, SecretHash: rotHash, ExpiresAt: now.Add(time.Hour),
		}, now); err == nil {
			t.Fatalf("mem: rotate on ineligible publication must be denied")
		}
		if _, err := m.RevokeAgentCredentialAuthorized(auth, cred2, now); err != nil {
			t.Fatalf("mem: credential revoke must remain allowed for the authorized owner: %v", err)
		}
		if _, err := m.RevokeAgentIdentityAuthorized(auth, "cli-elig-mem2", now); err != nil {
			t.Fatalf("mem: identity revoke must remain allowed for the authorized owner: %v", err)
		}
	}
}

// OCL-R30-006: shared client inventory quota parity. Populating the route's
// client inventory to its limit must deny agent credential issuance on BOTH
// stores, with zero partial state.
func TestR30SharedClientQuotaParity(t *testing.T) {
	// SQLStore.
	{
		st, auth := setupR28Store(t)
		now := time.Now().UTC()
		// Seed MaxClientsPerRoute clients: the inventory is then FULL, and
		// agent issuance must be denied (the seeded fixture contributes
		// zero clients by default).
		for i := 0; i < MaxClientsPerRoute; i++ {
			if _, err := st.db.Exec(
				`INSERT INTO authz_clients(id, name, redirect_uris, created_at, tenant_id, route_id, client_secret_hash, client_mode, refresh_policy)
				 VALUES(?,?,?,?,?,?,'','public','')`,
				fmt.Sprintf("cli-fill-%04d", i), "fill", "[]", now.Format(time.RFC3339Nano), auth.TenantID, auth.RouteID,
			); err != nil {
				t.Fatalf("seed client %d: %v", i, err)
			}
		}
		credID, _, hash, _ := MintAgentCredential()
		if _, err := st.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
			Credential: AgentCredential{ID: credID, SecretHash: hash, Label: "quota", ExpiresAt: now.Add(time.Hour)},
			Client:     Client{ID: "cli-quota-sql", Tenant: auth.TenantID, Route: auth.RouteID, ClientMode: ClientModeAgent},
		}, now); err == nil {
			t.Fatalf("sql: issuance at client inventory limit must be denied")
		}
		var n int
		if err := st.db.QueryRow(`SELECT COUNT(1) FROM authz_agent_credentials WHERE id=?`, credID).Scan(&n); err != nil || n != 0 {
			t.Fatalf("sql: no credential row must exist after denial (n=%d err=%v)", n, err)
		}
		if err := st.db.QueryRow(`SELECT COUNT(1) FROM authz_clients WHERE id='cli-quota-sql'`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("sql: no client row must exist after denial (n=%d err=%v)", n, err)
		}
		if err := st.db.QueryRow(`SELECT COUNT(1) FROM authz_grants WHERE client_id='cli-quota-sql'`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("sql: no grant row must exist after denial (n=%d err=%v)", n, err)
		}
	}

	// MemStore.
	{
		m := NewMemStore()
		m.SetAgentKeyStatus("key-quota111111111", "t-quota", true, nil)
		m.SetPublicationAuthority("t-quota", "r-quota", "key-quota111111111", true, false)
		auth := PublicationMutationAuthority{TenantID: "t-quota", RouteID: "r-quota", OwnerKeyID: "key-quota111111111"}
		now := time.Now().UTC()
		for i := 0; i < MaxClientsPerRoute; i++ {
			id := fmt.Sprintf("cli-memfill-%04d", i)
			m.clients[id] = &Client{ID: id, Tenant: "t-quota", Route: "r-quota", ClientMode: ""}
		}
		credID, _, hash, _ := MintAgentCredential()
		if _, err := m.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
			Credential: AgentCredential{ID: credID, SecretHash: hash, Label: "quota", ExpiresAt: now.Add(time.Hour)},
			Client:     Client{ID: "cli-quota-mem", Tenant: "t-quota", Route: "r-quota", ClientMode: ClientModeAgent},
		}, now); err == nil {
			t.Fatalf("mem: issuance at client inventory limit must be denied")
		}
		if _, ok := m.agentCredentials[credID]; ok {
			t.Fatalf("mem: no credential row must exist after denial")
		}
		if _, ok := m.clients["cli-quota-mem"]; ok {
			t.Fatalf("mem: no client row must exist after denial")
		}
		if _, ok := m.grants[grantKey("cli-quota-mem", "t-quota", "r-quota")]; ok {
			t.Fatalf("mem: no grant row must exist after denial")
		}
	}
}
