package authz

import (
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// CreateGrant inserts a grant. An existing grant is rejected so a pending
// approval cannot be silently overwritten.
func (s *SQLStore) CreateGrant(g Grant) error {
	if g.ClientID == "" || g.Tenant == "" || g.Route == "" {
		return fmt.Errorf("authz: grant requires client, tenant, and route")
	}
	client, cerr := s.GetClient(g.ClientID)
	if cerr != nil {
		return fmt.Errorf("authz: grant for unknown client %q: %w", g.ClientID, cerr)
	}
	if client.Tenant == "" || client.Route == "" {
		return fmt.Errorf("authz: client %q has no route registration scope; refusing grant", g.ClientID)
	}
	if client.Tenant != g.Tenant || client.Route != g.Route {
		return fmt.Errorf("authz: client %q is registered for tenant %q route %q, not tenant %q route %q",
			g.ClientID, client.Tenant, client.Route, g.Tenant, g.Route)
	}
	allowedScopes := strings.Join(g.EffectiveAllowedScopes(), " ")
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(
		`INSERT INTO authz_grants(client_id, tenant_id, route_id, status, created_at, updated_at, allowed_scopes) VALUES(?,?,?,?,?,?,?)`,
		g.ClientID, g.Tenant, g.Route, string(g.Status), now, now, allowedScopes)
	if err != nil {
		return fmt.Errorf("authz: create grant: %w", err)
	}
	return nil
}

// GetGrant loads a grant.
func (s *SQLStore) GetGrant(clientID, tenant, route string) (*Grant, error) {
	var (
		g              Grant
		status         string
		createdAt      string
		updatedAt      string
		pairingHash    string
		pairingIssued  string
		pairingExpires string
		pairingUsed    sql.NullString
		skipPairing    int
		allowedScopes  string
	)
	err := s.db.QueryRow(
		`SELECT client_id, tenant_id, route_id, status, created_at, updated_at,
		        pairing_hash, pairing_issued_at, pairing_expires_at, pairing_consumed_at,
		        skip_pairing, auth_method, trust_policy_id, owner_issuer, owner_subject,
		        allowed_scopes
		 FROM authz_grants WHERE client_id=? AND tenant_id=? AND route_id=?`,
		clientID, tenant, route).
		Scan(&g.ClientID, &g.Tenant, &g.Route, &status, &createdAt, &updatedAt,
			&pairingHash, &pairingIssued, &pairingExpires, &pairingUsed, &skipPairing,
			&g.Provenance.Method, &g.Provenance.TrustPolicyID, &g.Provenance.OwnerIssuer, &g.Provenance.OwnerSubject,
			&allowedScopes)
	if err != nil {
		return nil, fmt.Errorf("authz: get grant: %w", err)
	}
	g.Status = GrantStatus(status)
	g.SkipPairing = skipPairing != 0
	g.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	g.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAt)
	g.PairingHash = pairingHash
	g.PairingIssuedAt, _ = time.Parse(time.RFC3339Nano, pairingIssued)
	g.PairingExpiresAt, _ = time.Parse(time.RFC3339Nano, pairingExpires)
	if pairingUsed.Valid {
		t, _ := time.Parse(time.RFC3339Nano, pairingUsed.String)
		g.PairingConsumedAt = &t
	}
	if parsed := ParseScopeString(allowedScopes); len(parsed) > 0 {
		g.AllowedScopes = parsed
	} else {
		g.AllowedScopes = DefaultGrantAllowedScopes()
	}
	return &g, nil
}

// SetPairingSecret stores only the hash of the pairing secret, stamps its
// expiry, and clears any prior consumption so a rotated credential starts
// clean. It fails if the grant does not exist: a silently-dropped secret
// would look like a successful approval while the consent step can never
// succeed.
func (s *SQLStore) SetPairingSecret(clientID, tenant, route, secret string, ttl time.Duration) error {
	if secret == "" {
		return fmt.Errorf("authz: pairing secret is required")
	}
	if ttl <= 0 {
		return fmt.Errorf("authz: pairing ttl must be positive")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	expires := time.Now().UTC().Add(ttl).Format(time.RFC3339Nano)
	res, err := s.db.Exec(
		`UPDATE authz_grants SET pairing_hash=?, pairing_issued_at=?, pairing_expires_at=?,
		 pairing_consumed_at=NULL, updated_at=?
		 WHERE client_id=? AND tenant_id=? AND route_id=?`,
		HashSecret(secret), now, expires, now, clientID, tenant, route)
	if err != nil {
		return fmt.Errorf("authz: set pairing secret: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("authz: set pairing secret: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("authz: no grant for client %q tenant %q route %q", clientID, tenant, route)
	}
	return nil
}

// ConsumePairingSecret atomically validates and burns the pairing secret:
// read, expiry, consumption, and compare all happen in one transaction, so
// a replay cannot race the single-use consumption. A wrong, expired, or
// already-used secret fails closed without burning anything.
func (s *SQLStore) ConsumePairingSecret(clientID, tenant, route, secret string) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, fmt.Errorf("authz: pairing tx: %w", err)
	}
	defer tx.Rollback()
	var (
		stored  string
		expires string
		used    sql.NullString
	)
	err = tx.QueryRow(
		`SELECT pairing_hash, pairing_expires_at, pairing_consumed_at
		 FROM authz_grants WHERE client_id=? AND tenant_id=? AND route_id=?`,
		clientID, tenant, route).Scan(&stored, &expires, &used)
	if err != nil {
		return false, fmt.Errorf("authz: check pairing secret: %w", err)
	}
	if stored == "" || used.Valid {
		return false, nil
	}
	// Fail closed on unusable expiry state: an empty or unparseable
	// timestamp means the persisted state is corrupt, and a credential
	// whose expiry cannot be proven unexpired is denied. The old
	// condition (perr == nil && expired) skipped the check entirely
	// when parsing failed, turning corruption into an eternal
	// credential.
	exp, perr := time.Parse(time.RFC3339Nano, expires)
	if perr != nil || exp.IsZero() || time.Now().After(exp) {
		return false, nil
	}
	if !hmac.Equal([]byte(stored), []byte(HashSecret(secret))) {
		return false, nil
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.Exec(
		`UPDATE authz_grants SET pairing_consumed_at=?, updated_at=?
		 WHERE client_id=? AND tenant_id=? AND route_id=?`,
		now, now, clientID, tenant, route); err != nil {
		return false, fmt.Errorf("authz: consume pairing secret: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("authz: pairing commit: %w", err)
	}
	return true, nil
}

// initiated an authorize request. A revoked grant is never resurrected:
// the conditional upsert leaves a revoked row untouched, and a
// zero-row-count result is reported as a refusal.
func (s *SQLStore) ApproveGrant(clientID, tenant, route string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.Exec(
		`INSERT INTO authz_grants(client_id, tenant_id, route_id, status, created_at, updated_at)
		 VALUES(?,?,?,?,?,?)
		 ON CONFLICT(client_id, tenant_id, route_id)
		 DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at
		 WHERE authz_grants.status <> 'revoked'`,
		clientID, tenant, route, string(GrantActive), now, now)
	if err != nil {
		return fmt.Errorf("authz: approve grant: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("authz: grant for client %q route %q is revoked; revocation is terminal", clientID, route)
	}
	return nil
}

// ApproveGrantWithPairingSecret activates the grant and issues the pairing
// credential in ONE transaction. An approval whose credential cannot be
// persisted must not leave an ACTIVE grant that no consent can complete,
// and a revoked grant is refused.
func (s *SQLStore) ApproveGrantWithPairingSecret(clientID, tenant, route, secret string, ttl time.Duration) error {
	if secret == "" {
		return fmt.Errorf("authz: pairing secret is required")
	}
	if ttl <= 0 {
		return fmt.Errorf("authz: pairing ttl must be positive")
	}
	client, cerr := s.GetClient(clientID)
	if cerr != nil {
		return fmt.Errorf("authz: approve grant for unknown client %q: %w", clientID, cerr)
	}
	if client.Tenant == "" || client.Route == "" {
		return fmt.Errorf("authz: client %q has no route registration scope; refusing approval", clientID)
	}
	if client.Tenant != tenant || client.Route != route {
		return fmt.Errorf("authz: client %q is registered for tenant %q route %q, not tenant %q route %q",
			clientID, client.Tenant, client.Route, tenant, route)
	}
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	expires := now.Add(ttl).Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("authz: approve tx: %w", err)
	}
	defer tx.Rollback()
	var fedCount int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_visitor_policies
		 WHERE tenant_id=? AND route_id=? AND mode='federated' AND enabled=1 AND revoked_at IS NULL`,
		tenant, route,
	).Scan(&fedCount); err != nil {
		return fmt.Errorf("authz: check visitor auth policy: %w", err)
	}
	if fedCount > 0 {
		return fmt.Errorf("%w: pairing approval is prohibited on federated route", ErrFederatedPolicyRequired)
	}
	var status string
	err = tx.QueryRow(
		`SELECT status FROM authz_grants WHERE client_id=? AND tenant_id=? AND route_id=?`,
		clientID, tenant, route).Scan(&status)
	if err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("authz: approve grant: %w", err)
	}
	if err == nil && status == string(GrantRevoked) {
		return fmt.Errorf("authz: grant for client %q route %q is revoked; revocation is terminal", clientID, route)
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_grants(client_id, tenant_id, route_id, status, created_at, updated_at,
		   pairing_hash, pairing_issued_at, pairing_expires_at, pairing_consumed_at, auth_method)
		 VALUES(?,?,?,?,?,?,?,?,?,NULL,?)
		 ON CONFLICT(client_id, tenant_id, route_id)
		 DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at,
		   pairing_hash=excluded.pairing_hash, pairing_issued_at=excluded.pairing_issued_at,
		   pairing_expires_at=excluded.pairing_expires_at, pairing_consumed_at=NULL,
		   auth_method=excluded.auth_method
		 WHERE authz_grants.status <> 'revoked'`,
		clientID, tenant, route, string(GrantActive), nowStr, nowStr,
		HashSecret(secret), nowStr, expires, GrantMethodPairing); err != nil {
		return fmt.Errorf("authz: approve grant: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("authz: approve commit: %w", err)
	}
	return nil
}

// ApproveGrantDirect activates a grant with skip_pairing=1 for a client
// registered in the same tenant (including cross-route grants).
func (s *SQLStore) ApproveGrantDirect(clientID, tenant, route string) error {
	client, cerr := s.GetClient(clientID)
	if cerr != nil {
		return fmt.Errorf("authz: approve grant for unknown client %q: %w", clientID, cerr)
	}
	if client.Tenant == "" {
		return fmt.Errorf("authz: client %q has no tenant registration scope; refusing approval", clientID)
	}
	if client.Tenant != tenant {
		return fmt.Errorf("authz: client %q is registered for tenant %q, not tenant %q",
			clientID, client.Tenant, tenant)
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("authz: approve direct tx: %w", err)
	}
	defer tx.Rollback()
	var fedCount int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_visitor_policies
		 WHERE tenant_id=? AND route_id=? AND mode='federated' AND enabled=1 AND revoked_at IS NULL`,
		tenant, route,
	).Scan(&fedCount); err != nil {
		return fmt.Errorf("authz: check visitor auth policy: %w", err)
	}
	if fedCount > 0 {
		return fmt.Errorf("%w: direct approval is prohibited on federated route", ErrFederatedPolicyRequired)
	}
	var status string
	err = tx.QueryRow(
		`SELECT status FROM authz_grants WHERE client_id=? AND tenant_id=? AND route_id=?`,
		clientID, tenant, route).Scan(&status)
	if err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("authz: approve direct grant: %w", err)
	}
	if err == nil && status == string(GrantRevoked) {
		return fmt.Errorf("authz: grant for client %q route %q is revoked; revocation is terminal", clientID, route)
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_grants(client_id, tenant_id, route_id, status, created_at, updated_at, skip_pairing, auth_method)
		 VALUES(?,?,?,?,?,?,1,?)
		 ON CONFLICT(client_id, tenant_id, route_id)
		 DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at, skip_pairing=1, auth_method=excluded.auth_method
		 WHERE authz_grants.status <> 'revoked'`,
		clientID, tenant, route, string(GrantActive), nowStr, nowStr, GrantMethodDirectOperator); err != nil {
		return fmt.Errorf("authz: approve direct grant: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("authz: approve direct commit: %w", err)
	}
	return nil
}

// ApproveGrantWithProvenance atomically activates a grant with explicit
// authorization provenance (e.g. federated_oidc + trust_policy_id + issuer +
// subject). It refuses revoked grants and cross-tenant clients (OCL-005, OCL-006).
func (s *SQLStore) ApproveGrantWithProvenance(clientID, tenant, route string, skipPairing bool, prov GrantProvenance) error {
	client, cerr := s.GetClient(clientID)
	if cerr != nil {
		return fmt.Errorf("authz: approve grant for unknown client %q: %w", clientID, cerr)
	}
	if client.Tenant == "" || client.Tenant != tenant {
		return fmt.Errorf("authz: client %q is not registered for tenant %q", clientID, tenant)
	}
	if prov.Method == "" {
		prov.Method = GrantMethodLegacy
	}
	skipInt := 0
	if skipPairing {
		skipInt = 1
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("authz: approve provenance tx: %w", err)
	}
	defer tx.Rollback()
	var status string
	err = tx.QueryRow(
		`SELECT status FROM authz_grants WHERE client_id=? AND tenant_id=? AND route_id=?`,
		clientID, tenant, route).Scan(&status)
	if err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("authz: check grant status: %w", err)
	}
	if err == nil && status == string(GrantRevoked) {
		return fmt.Errorf("authz: grant for client %q route %q is revoked; revocation is terminal", clientID, route)
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_grants(
		   client_id, tenant_id, route_id, status, created_at, updated_at,
		   skip_pairing, auth_method, trust_policy_id, owner_issuer, owner_subject)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?)
		 ON CONFLICT(client_id, tenant_id, route_id)
		 DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at,
		   skip_pairing=excluded.skip_pairing, auth_method=excluded.auth_method,
		   trust_policy_id=excluded.trust_policy_id, owner_issuer=excluded.owner_issuer,
		   owner_subject=excluded.owner_subject
		 WHERE authz_grants.status <> 'revoked'`,
		clientID, tenant, route, string(GrantActive), nowStr, nowStr,
		skipInt, prov.Method, prov.TrustPolicyID, prov.OwnerIssuer, prov.OwnerSubject); err != nil {
		return fmt.Errorf("authz: approve grant with provenance: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("authz: approve provenance commit: %w", err)
	}
	return nil
}

// ApproveFederatedGrantAtomic transactionally validates client identity &
// revocation, publication existence & non-revocation (when mcp_publications
// exists), current visitor policy state & revision, allowed issuer & subject,
// current trust policy state & exact redirect match, and grant non-revocation
// inside a SINGLE SQLite transaction before activating the federated grant
// (OCL-005). Any concurrent revocation or policy replacement during IdP token
// exchange rolls back cleanly without activating a grant.
func (s *SQLStore) ApproveFederatedGrantAtomic(req FederatedGrantActivation) error {
	if req.ClientID == "" || req.Tenant == "" || req.Route == "" {
		return fmt.Errorf("authz: federated grant activation requires client, tenant, and route")
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("authz: federated grant tx: %w", err)
	}
	defer tx.Rollback()

	// 1. Verify client identity, revocation, route scope, and redirect URI binding.
	var (
		cTenant   string
		cRoute    string
		cURIsJSON string
		cRevoked  sql.NullString
	)
	if err := tx.QueryRow(
		`SELECT tenant_id, route_id, redirect_uris, revoked_at FROM authz_clients WHERE id=?`,
		req.ClientID,
	).Scan(&cTenant, &cRoute, &cURIsJSON, &cRevoked); err != nil {
		return fmt.Errorf("authz: client %q unknown: %w", req.ClientID, err)
	}
	if cRevoked.Valid {
		return fmt.Errorf("authz: client %q is revoked", req.ClientID)
	}
	if cTenant == "" || cTenant != req.Tenant || (cRoute != "" && cRoute != req.Route) {
		return fmt.Errorf("authz: client %q is not bound to tenant %q route %q", req.ClientID, req.Tenant, req.Route)
	}
	var clientURIs []string
	if err := json.Unmarshal([]byte(cURIsJSON), &clientURIs); err != nil {
		return fmt.Errorf("authz: decode client redirect_uris: %w", err)
	}
	if req.RedirectURI != "" {
		if err := ValidateRedirectURI(req.RedirectURI, clientURIs); err != nil {
			return fmt.Errorf("authz: redirect_uri not bound to client: %w", err)
		}
	}

	// 2. Verify publication identity & non-revocation when mcp_publications exists.
	var pubTable string
	if err := tx.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='mcp_publications'`).Scan(&pubTable); err == nil && pubTable != "" {
		var pubRevoked sql.NullString
		if err := tx.QueryRow(
			`SELECT revoked_at FROM mcp_publications WHERE route_id=? AND tenant_id=?`,
			req.Route, req.Tenant,
		).Scan(&pubRevoked); err != nil {
			return fmt.Errorf("authz: publication %q not found for tenant %q", req.Route, req.Tenant)
		}
		if pubRevoked.Valid {
			return fmt.Errorf("authz: publication %q is revoked", req.Route)
		}
	}

	// 3. Verify current visitor policy state, revision, issuer, and allowed subject.
	var (
		vp        VisitorAuthPolicy
		subsJSON  string
		vpEnabled int
		vpRevoked sql.NullString
	)
	err = tx.QueryRow(
		`SELECT tenant_id, route_id, mode, issuer, client_id, allowed_subjects_json,
		        client_policy, enabled, revision, revoked_at
		 FROM authz_visitor_policies WHERE tenant_id=? AND route_id=?`,
		req.Tenant, req.Route,
	).Scan(&vp.TenantID, &vp.RouteID, &vp.Mode, &vp.Issuer, &vp.ClientID, &subsJSON,
		&vp.ClientPolicy, &vpEnabled, &vp.Revision, &vpRevoked)
	if err == sql.ErrNoRows {
		return fmt.Errorf("%w: visitor auth policy absent", ErrPolicyRevisionMismatch)
	}
	if err != nil {
		return fmt.Errorf("authz: verify visitor auth policy: %w", err)
	}
	vp.Enabled = vpEnabled != 0
	if vpRevoked.Valid {
		t, _ := time.Parse(time.RFC3339Nano, vpRevoked.String)
		vp.RevokedAt = &t
	}
	_ = json.Unmarshal([]byte(subsJSON), &vp.AllowedSubjects)
	if !vp.IsActiveFederated() {
		return fmt.Errorf("%w: visitor auth policy inactive or revoked", ErrPolicyRevisionMismatch)
	}
	if req.ExpectedPolicyRevision > 0 && vp.Revision != req.ExpectedPolicyRevision {
		return fmt.Errorf("%w: expected revision %d, current %d", ErrPolicyRevisionMismatch, req.ExpectedPolicyRevision, vp.Revision)
	}
	if !vp.AllowsSubject(req.OwnerIssuer, req.OwnerSubject) {
		return fmt.Errorf("authz: subject is not allowed by active visitor auth policy")
	}

	// 4. Verify current trust policy state (when required by client_policy or bound by tx).
	if vp.ClientPolicy != "" || req.TrustPolicyID != "" {
		if req.TrustPolicyID == "" {
			return fmt.Errorf("%w: missing required trust policy binding", ErrTrustPolicyInactive)
		}
		var (
			tpTenant   string
			tpRoute    string
			tpKind     string
			tpURIsJSON string
			tpEnabled  int
			tpRevoked  sql.NullString
		)
		err = tx.QueryRow(
			`SELECT tenant_id, route_id, kind, redirect_uris_json, enabled, revoked_at
			 FROM authz_trust_policies WHERE id=?`,
			req.TrustPolicyID,
		).Scan(&tpTenant, &tpRoute, &tpKind, &tpURIsJSON, &tpEnabled, &tpRevoked)
		if err != nil || tpTenant != req.Tenant || tpRoute != req.Route || tpEnabled != 1 || tpRevoked.Valid {
			return ErrTrustPolicyInactive
		}
		var tpURIs []string
		if uerr := json.Unmarshal([]byte(tpURIsJSON), &tpURIs); uerr != nil || !ExactRedirectURISetEqual(tpURIs, clientURIs) {
			return ErrTrustPolicyInactive
		}
		if vp.ClientPolicy != "" && vp.ClientPolicy != "custom" && tpKind != vp.ClientPolicy {
			return ErrTrustPolicyInactive
		}
	}

	// 5. Verify existing grant is not revoked (revocation is terminal).
	var status string
	err = tx.QueryRow(
		`SELECT status FROM authz_grants WHERE client_id=? AND tenant_id=? AND route_id=?`,
		req.ClientID, req.Tenant, req.Route,
	).Scan(&status)
	if err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("authz: check grant status: %w", err)
	}
	if err == nil && status == string(GrantRevoked) {
		return fmt.Errorf("authz: grant for client %q route %q is revoked; revocation is terminal", req.ClientID, req.Route)
	}

	// 6. Atomically activate the federated grant.
	res, err := tx.Exec(
		`INSERT INTO authz_grants(
		   client_id, tenant_id, route_id, status, created_at, updated_at,
		   skip_pairing, auth_method, trust_policy_id, owner_issuer, owner_subject)
		 VALUES(?,?,?,?,?,?,0,?,?,?,?)
		 ON CONFLICT(client_id, tenant_id, route_id)
		 DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at,
		   skip_pairing=0, auth_method=excluded.auth_method,
		   trust_policy_id=excluded.trust_policy_id, owner_issuer=excluded.owner_issuer,
		   owner_subject=excluded.owner_subject
		 WHERE authz_grants.status <> 'revoked'`,
		req.ClientID, req.Tenant, req.Route, string(GrantActive), nowStr, nowStr,
		GrantMethodFederatedOIDC, req.TrustPolicyID, req.OwnerIssuer, req.OwnerSubject,
	)
	if err != nil {
		return fmt.Errorf("authz: activate federated grant: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("authz: grant for client %q route %q is revoked; revocation is terminal", req.ClientID, req.Route)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("authz: commit federated grant: %w", err)
	}
	return nil
}

// RevokeGrant sets a grant revoked. It is immediate and permanent.
// RevokeGrantsForRoute revokes every grant of one route in one statement.
func (s *SQLStore) RevokeGrantsForRoute(tenant, route string) (int, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.Exec(
		`UPDATE authz_grants SET status='revoked', updated_at=?
		 WHERE tenant_id=? AND route_id=? AND status<>'revoked'`,
		now, tenant, route)
	if err != nil {
		return 0, fmt.Errorf("authz: revoke grants for route: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
func (s *SQLStore) RevokeGrant(clientID, tenant, route string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.Exec(
		`UPDATE authz_grants SET status=?, updated_at=? WHERE client_id=? AND tenant_id=? AND route_id=?`,
		string(GrantRevoked), now, clientID, tenant, route)
	if err != nil {
		return fmt.Errorf("authz: revoke grant: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("authz: no grant to revoke for client %q route %q", clientID, route)
	}
	return nil
}

// ListGrants returns every grant, newest first, joined with client metadata.
func (s *SQLStore) ListGrants() ([]Grant, error) {
	rows, err := s.db.Query(
		`SELECT g.client_id, COALESCE(c.name, ''), COALESCE(c.redirect_uris, '[]'),
		        g.tenant_id, g.route_id, g.status, g.created_at, g.updated_at, g.skip_pairing,
		        g.auth_method, g.trust_policy_id, g.owner_issuer, g.owner_subject
		 FROM authz_grants g
		 LEFT JOIN authz_clients c ON c.id = g.client_id
		 ORDER BY g.created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("authz: list grants: %w", err)
	}
	defer rows.Close()
	var out []Grant
	for rows.Next() {
		var g Grant
		var status, createdAt, updatedAt, redirectsJSON string
		var skipPairing int
		if err := rows.Scan(&g.ClientID, &g.ClientName, &redirectsJSON,
			&g.Tenant, &g.Route, &status, &createdAt, &updatedAt, &skipPairing,
			&g.Provenance.Method, &g.Provenance.TrustPolicyID, &g.Provenance.OwnerIssuer, &g.Provenance.OwnerSubject); err != nil {
			return nil, fmt.Errorf("authz: scan grant: %w", err)
		}
		g.Status = GrantStatus(status)
		g.SkipPairing = skipPairing != 0
		_ = json.Unmarshal([]byte(redirectsJSON), &g.RedirectURIs)
		if t, err := time.Parse(time.RFC3339Nano, createdAt); err == nil {
			g.CreatedAt = t
		}
		if t, err := time.Parse(time.RFC3339Nano, updatedAt); err == nil {
			g.UpdatedAt = t
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
