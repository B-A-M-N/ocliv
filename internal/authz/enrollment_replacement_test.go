package authz

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/store"
)

// setupReplacementTestDB opens a real SQLite store with the schema applied.
func setupReplacementTestDB(t *testing.T) (*SQLStore, PublicationMutationAuthority) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "ocliv.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SQL().SetMaxOpenConns(1)

	tenant := "t-repl"
	routeID := "rt-repl-1"
	ownerKey := "key-owner-repl"
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.SQL().Exec(`INSERT INTO tenants(id, status, created_at) VALUES(?,?,?)`, tenant, "active", now); err != nil {
		t.Fatalf("insert tenant: %v", err)
	}
	if _, err := db.SQL().Exec(`INSERT INTO agent_keys(id, tenant_id, ed25519_public, status, created_at) VALUES(?,?,?,?,?)`, ownerKey, tenant, []byte("pub"), "active", now); err != nil {
		t.Fatalf("insert key: %v", err)
	}
	if _, err := db.SQL().Exec(
		`INSERT INTO mcp_publications(route_id, external_host, lease_id, profile, pub_name, tenant_id, owner_key_id, created_at, updated_at, verified_at, desired_enabled)
		 VALUES(?,?,NULL,?,?,?,?,?,?,?,1)`,
		routeID, "stage.example.org", "managed-oauth", "demo", tenant, ownerKey, now, now, now,
	); err != nil {
		t.Fatalf("insert publication: %v", err)
	}
	return NewSQLStore(db.SQL()), PublicationMutationAuthority{TenantID: tenant, RouteID: routeID, OwnerKeyID: ownerKey}
}

func newRedeemedEnrollment(t *testing.T, st *SQLStore, auth PublicationMutationAuthority, now time.Time) (enrollmentID, clientID string) {
	t.Helper()
	id, _, capHash, err := MintEnrollmentCapability()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if err := st.CreateEnrollmentAuthorized(auth, Enrollment{
		ID: id, CapHash: capHash, AllowedScopes: []string{"mcp:tools"},
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
	clientID = "cli_repl_" + id[:12]
	if _, err := st.RegisterEnrollmentCandidate(capHash, auth.TenantID, auth.RouteID, Client{
		ID: clientID, Name: "Repl", RedirectURIs: []string{"https://chatgpt.com/connector_platform_oauth_redirect"},
		Tenant: auth.TenantID, Route: auth.RouteID, CreatedAt: now,
	}, now); err != nil {
		t.Fatalf("register candidate: %v", err)
	}
	if _, err := st.db.Exec(`UPDATE authz_enrollments SET state=?, claimed_client_id=? WHERE id=?`,
		EnrollmentStateRedeemed, clientID, id); err != nil {
		t.Fatalf("force redeem: %v", err)
	}
	if err := st.ApproveGrant(clientID, auth.TenantID, auth.RouteID); err != nil {
		t.Fatalf("approve grant: %v", err)
	}
	return id, clientID
}

// OCL-R28-011: the replacement path enforces the same federated-policy
// prohibition as initial issuance, via the shared transaction-aware helper.
func TestReauthorizeRejectsFederatedRoute(t *testing.T) {
	st, auth := setupReplacementTestDB(t)
	now := time.Now().UTC()
	prevID, _ := newRedeemedEnrollment(t, st, auth, now)

	if _, err := st.db.Exec(
		`INSERT INTO authz_visitor_policies(tenant_id, route_id, mode, issuer, client_id, enabled, created_at, updated_at)
		 VALUES(?,?,?,?,?,1,?,?)`,
		auth.TenantID, auth.RouteID, "federated", "https://issuer.example.com", "client-fed", now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
	); err != nil {
		t.Fatalf("insert federated policy: %v", err)
	}

	repl := Enrollment{ID: "enr-repl-fed", CapHash: "cap-fed", AllowedScopes: []string{"mcp:tools"}, ExpiresAt: now.Add(time.Hour)}
	if _, err := st.ReauthorizeEnrollmentAuthorized(auth, prevID, repl, now); err == nil {
		t.Fatalf("replacement on federated route must be rejected")
	} else if !errors.Is(err, ErrFederatedPolicyRequired) {
		t.Fatalf("expected ErrFederatedPolicyRequired, got %v", err)
	}
	// Previous enrollment untouched.
	var state string
	if err := st.db.QueryRow(`SELECT state FROM authz_enrollments WHERE id=?`, prevID).Scan(&state); err != nil || state != EnrollmentStateRedeemed {
		t.Fatalf("prev enrollment mutated by rejected replacement: %q %v", state, err)
	}
}

// OCL-R28-011: the replacement path enforces the shared enrollment lifetime
// bounds (MaxEnrollmentTTL 24h) — no replacement surface may invent its own.
func TestReauthorizeRejectsOverlongTTL(t *testing.T) {
	st, auth := setupReplacementTestDB(t)
	now := time.Now().UTC()
	prevID, _ := newRedeemedEnrollment(t, st, auth, now)

	repl := Enrollment{ID: "enr-repl-ttl", CapHash: "cap-ttl", AllowedScopes: []string{"mcp:tools"}, ExpiresAt: now.Add(25 * 24 * time.Hour)}
	if _, err := st.ReauthorizeEnrollmentAuthorized(auth, prevID, repl, now); err == nil {
		t.Fatalf("replacement exceeding MaxEnrollmentTTL must be rejected")
	} else if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
}

// OCL-R28-011: only the FIRST replacement wins. After one replacement
// commits, the revoked previous enrollment cannot acquire a second successor.
func TestReauthorizeSingleSuccessor(t *testing.T) {
	st, auth := setupReplacementTestDB(t)
	now := time.Now().UTC()
	prevID, _ := newRedeemedEnrollment(t, st, auth, now)

	first := Enrollment{ID: "enr-succ-1", CapHash: "cap-succ-1", AllowedScopes: []string{"mcp:tools"}, ExpiresAt: now.Add(time.Hour)}
	if _, err := st.ReauthorizeEnrollmentAuthorized(auth, prevID, first, now); err != nil {
		t.Fatalf("first replacement failed: %v", err)
	}
	second := Enrollment{ID: "enr-succ-2", CapHash: "cap-succ-2", AllowedScopes: []string{"mcp:tools"}, ExpiresAt: now.Add(time.Hour)}
	// After the first replacement commits, the previous enrollment is
	// revoked: it can never acquire a second successor (single-successor
	// invariant). The store rejects the attempt either as already-replaced
	// (successor check) or already-revoked.
	if _, err := st.ReauthorizeEnrollmentAuthorized(auth, prevID, second, now); err == nil {
		t.Fatalf("second replacement of a replaced enrollment must fail")
	} else if !errors.Is(err, ErrEnrollmentConsumed) && !errors.Is(err, ErrEnrollmentRevoked) {
		t.Fatalf("expected ErrEnrollmentConsumed or ErrEnrollmentRevoked, got %v", err)
	}
	if _, err := st.GetEnrollmentByID("enr-succ-2", auth.TenantID, auth.RouteID); err == nil {
		t.Fatalf("second successor must not exist")
	}
}

// OCL-R28-011: a replacement failure caused by bad replacement data (foreign
// key / unique violation) rolls back the ENTIRE transaction — the previous
// enrollment, its client, and its grant remain fully valid and redeemable.
func TestReauthorizeRollbackKeepsPreviousRedeemable(t *testing.T) {
	st, auth := setupReplacementTestDB(t)
	now := time.Now().UTC()
	prevID, clientID := newRedeemedEnrollment(t, st, auth, now)

	// Duplicate cap_hash violates the UNIQUE constraint on the replacement
	// insert, aborting the transaction after the revocation statements ran.
	repl := Enrollment{ID: "enr-rollback", CapHash: "cap-dup", AllowedScopes: []string{"mcp:tools"}, ExpiresAt: now.Add(time.Hour)}
	if err := st.CreateEnrollmentAuthorized(auth, Enrollment{
		ID: "enr-capdup-blocker", CapHash: "cap-dup", AllowedScopes: []string{"mcp:tools"},
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create blocker: %v", err)
	}
	if _, err := st.ReauthorizeEnrollmentAuthorized(auth, prevID, repl, now); err == nil {
		t.Fatalf("duplicate cap_hash replacement must fail")
	}

	var state, claimed string
	if err := st.db.QueryRow(`SELECT state, claimed_client_id FROM authz_enrollments WHERE id=?`, prevID).Scan(&state, &claimed); err != nil {
		t.Fatalf("reload prev: %v", err)
	}
	if state != EnrollmentStateRedeemed || claimed != clientID {
		t.Fatalf("prev enrollment mutated by failed replacement: state=%q claimed=%q", state, claimed)
	}
	if g, _ := st.GetGrant(clientID, auth.TenantID, auth.RouteID); g == nil || g.Status != GrantActive {
		t.Fatalf("grant must remain active after rollback: %+v", g)
	}
	if c, _ := st.GetClient(clientID); c == nil || c.RevokedAt != nil {
		t.Fatalf("client must remain unrevoked after rollback")
	}
	if _, err := st.db.Exec(`DELETE FROM authz_enrollments WHERE id=?`, prevID); err != nil {
		t.Fatalf("rollback left the store unwritable: %v", err)
	}
}

// OCL-R28-011: a candidate-revocation SQL failure (injected via a SQLite
// trigger that aborts the UPDATE on authz_clients) rolls back the whole
// replacement transaction — the previous enrollment, client, and grant
// survive.
func TestReauthorizeRollbackOnCandidateRevocationFailure(t *testing.T) {
	st, auth := setupReplacementTestDB(t)
	now := time.Now().UTC()
	prevID, clientID := newRedeemedEnrollment(t, st, auth, now)

	// Inject a fault into the candidate-revocation step: any UPDATE against
	// authz_clients raises an error, which revokeEnrollmentBoundCredentialsInTx
	// must propagate (checked exec, OCL-R28-011) so the transaction rolls back.
	if _, err := st.db.Exec(`CREATE TRIGGER fault_authz_clients_update BEFORE UPDATE ON authz_clients
		BEGIN SELECT RAISE(ABORT, 'injected revocation fault'); END`); err != nil {
		t.Fatalf("create fault trigger: %v", err)
	}

	repl := Enrollment{ID: "enr-fault", CapHash: "cap-fault", AllowedScopes: []string{"mcp:tools"}, ExpiresAt: now.Add(time.Hour)}
	if _, err := st.ReauthorizeEnrollmentAuthorized(auth, prevID, repl, now); err == nil {
		t.Fatalf("replacement must fail when candidate-revocation SQL fails")
	} else if !errors.Is(err, ErrStoreFault) {
		t.Fatalf("expected ErrStoreFault, got %v", err)
	}

	var state, claimed string
	if err := st.db.QueryRow(`SELECT state, claimed_client_id FROM authz_enrollments WHERE id=?`, prevID).Scan(&state, &claimed); err != nil {
		t.Fatalf("reload prev: %v", err)
	}
	if state != EnrollmentStateRedeemed || claimed != clientID {
		t.Fatalf("prev enrollment mutated by faulted replacement: state=%q claimed=%q", state, claimed)
	}
	if g, _ := st.GetGrant(clientID, auth.TenantID, auth.RouteID); g == nil || g.Status != GrantActive {
		t.Fatalf("grant must remain active after faulted replacement: %+v", g)
	}
	if c, _ := st.GetClient(clientID); c == nil || c.RevokedAt != nil {
		t.Fatalf("client must remain unrevoked after faulted replacement")
	}

	// Remove the fault: the same replacement now commits.
	if _, err := st.db.Exec(`DROP TRIGGER fault_authz_clients_update`); err != nil {
		t.Fatalf("drop fault trigger: %v", err)
	}
	if _, err := st.ReauthorizeEnrollmentAuthorized(auth, prevID, repl, now); err != nil {
		t.Fatalf("replacement should commit after fault removal: %v", err)
	}
}

// OCL-R28-012: a redeemed enrollment is NOT automatically authorized — a
// revoked client or revoked grant projects Revoked, not Authorized.
func TestProjectAuthorizationStateRespectsClientAndGrant(t *testing.T) {
	now := time.Now().UTC()
	enr := Enrollment{
		ID: "enr-authz", State: EnrollmentStateRedeemed,
		CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
		ClaimedClientID: "cli-1",
	}
	if got := ProjectAuthorizationState(enr, now, nil, nil, nil); got != AuthzStateUnverified {
		t.Fatalf("nil client/grant on redeemed enrollment should project Unverified, got %q", got)
	}
	revokedAt := now.Add(-time.Minute)
	if got := ProjectAuthorizationState(enr, now, &Client{ID: "cli-1", RevokedAt: &revokedAt}, nil, nil); got != AuthzStateRevoked {
		t.Fatalf("revoked client must project Revoked, got %q", got)
	}
	if got := ProjectAuthorizationState(enr, now, nil, &Grant{ClientID: "cli-1", Status: GrantRevoked}, nil); got != AuthzStateRevoked {
		t.Fatalf("revoked grant must project Revoked, got %q", got)
	}
	if got := ProjectAuthorizationState(enr, now, &Client{ID: "cli-1"}, &Grant{ClientID: "cli-1", Status: GrantActive, Provenance: GrantProvenance{Method: GrantMethodCapabilityEnrollment}}, &PublicationAuthorityPolicy{}); got != AuthzStateAuthorized {
		t.Fatalf("active client+grant must project Authorized, got %q", got)
	}
}

// OCL-R28-012: activity projection is timestamp-ordered — the NEWEST
// observation decides, iteration order never matters, and a denial only
// suppresses success OLDER than itself.
func TestProjectActivityStateTimestampOrdered(t *testing.T) {
	now := time.Now().UTC()
	enr := Enrollment{ID: "enr-act", State: EnrollmentStateRedeemed, ClaimedClientID: "cli-1", ExpiresAt: now.Add(time.Hour)}
	older := now.Add(-30 * time.Minute)
	newer := now.Add(-5 * time.Minute)

	success := HostObservation{ClientID: "cli-1", Stage: StageClientMCPObserved, MCPOpKind: MCPOpKindToolsCall, TransportStatus: "ok", ResultCategory: "ok", ObservedAt: older}
	denied := HostObservation{ClientID: "cli-1", Stage: StageClientMCPObserved, ResultCategory: "denied", ObservedAt: newer}

	// Denial newer than success -> Offline, regardless of iteration order.
	if got := ProjectActivityState(enr, []HostObservation{success, denied}, now); got != ActivityStateOffline {
		t.Fatalf("newest denial must yield Offline, got %q", got)
	}
	if got := ProjectActivityState(enr, []HostObservation{denied, success}, now); got != ActivityStateOffline {
		t.Fatalf("iteration order must not matter (denied first), got %q", got)
	}

	// Success newer than denial -> proven success level wins.
	freshSuccess := HostObservation{ClientID: "cli-1", Stage: StageClientMCPObserved, MCPOpKind: MCPOpKindToolsCall, TransportStatus: "ok", ResultCategory: "ok", ObservedAt: newer}
	oldDenied := HostObservation{ClientID: "cli-1", Stage: StageClientMCPObserved, ResultCategory: "denied", ObservedAt: older}
	if got := ProjectActivityState(enr, []HostObservation{oldDenied, freshSuccess}, now); got != ActivityStateOperational {
		t.Fatalf("newest success must yield Operational, got %q", got)
	}

	// Equal timestamps: a success and a denial at the same instant are
	// unorderable evidence; the projection fails closed to Offline in both
	// shuffle orders (OCL-R28-012 iteration-order independence).
	sameTime := now.Add(-10 * time.Minute)
	a := HostObservation{ClientID: "cli-1", Stage: StageClientMCPObserved, MCPOpKind: MCPOpKindToolsCall, TransportStatus: "ok", ResultCategory: "ok", ObservedAt: sameTime}
	b := HostObservation{ClientID: "cli-1", Stage: StageClientMCPObserved, ResultCategory: "denied", ObservedAt: sameTime}
	if got := ProjectActivityState(enr, []HostObservation{a, b}, now); got != ActivityStateOffline {
		t.Fatalf("tie at identical timestamps must fail closed to Offline, got %q", got)
	}
	if got := ProjectActivityState(enr, []HostObservation{b, a}, now); got != ActivityStateOffline {
		t.Fatalf("tie at identical timestamps must fail closed to Offline (shuffled), got %q", got)
	}

	// Initialization-level success only proves Initialized even when newest.
	init := HostObservation{ClientID: "cli-1", Stage: StageClientMCPObserved, MCPOpKind: MCPOpKindInitialize, TransportStatus: "ok", ResultCategory: "ok", ObservedAt: newer}
	olderDenial := HostObservation{ClientID: "cli-1", Stage: StageClientMCPObserved, ResultCategory: "denied", ObservedAt: older}
	if got := ProjectActivityState(enr, []HostObservation{olderDenial, init}, now); got != ActivityStateInitialized {
		t.Fatalf("initialize success is at most Initialized, got %q", got)
	}
}

func TestReauthorizeOldEnrollmentWithIndependentNewerInvitation(t *testing.T) {
	st, auth := setupReplacementTestDB(t)
	now := time.Now().UTC()
	old, _ := newRedeemedEnrollment(t, st, auth, now.Add(-30*24*time.Hour))
	if err := st.CreateEnrollmentAuthorized(auth, Enrollment{ID: "independent", CapHash: "independent-hash", AllowedScopes: []string{"mcp:tools"}, CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	replacement := Enrollment{ID: "replacement-old", CapHash: "replacement-old-hash", AllowedScopes: []string{"mcp:tools"}, ExpiresAt: now.Add(15 * time.Minute)}
	if _, err := st.ReauthorizeEnrollmentAuthorized(auth, old, replacement, now); err != nil {
		t.Fatal(err)
	}
	if e, err := st.GetEnrollmentByID("independent", auth.TenantID, auth.RouteID); err != nil || e.State != EnrollmentStateOpen {
		t.Fatalf("independent enrollment changed: %+v %v", e, err)
	}
}
