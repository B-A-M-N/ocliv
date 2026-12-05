package authz

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// CreateTrustPolicy inserts a durable route-scoped exact-redirect trust policy.
func (s *SQLStore) CreateTrustPolicy(p ClientTrustPolicy) error {
	if p.ID == "" || p.TenantID == "" || p.RouteID == "" {
		return fmt.Errorf("authz: trust policy requires id, tenant_id, and route_id")
	}
	uris, err := ValidateTrustRedirectURIs(p.RedirectURIs)
	if err != nil {
		return err
	}
	urisJSON, err := json.Marshal(uris)
	if err != nil {
		return fmt.Errorf("authz: marshal trust policy redirect_uris: %w", err)
	}
	createdAt := p.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	enabled := 0
	if p.Enabled {
		enabled = 1
	}
	_, err = s.db.Exec(
		`INSERT INTO authz_trust_policies(id, tenant_id, route_id, owner_key_id, kind, redirect_uris_json, enabled, created_at)
		 VALUES(?,?,?,?,?,?,?,?)`,
		p.ID, p.TenantID, p.RouteID, p.OwnerKeyID, p.Kind, string(urisJSON), enabled, createdAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("authz: create trust policy: %w", err)
	}
	return nil
}

// ListTrustPolicies returns all active, unrevoked trust policies for (tenant, route).
func (s *SQLStore) ListTrustPolicies(tenant, route string) ([]ClientTrustPolicy, error) {
	rows, err := s.db.Query(
		`SELECT id, tenant_id, route_id, owner_key_id, kind, redirect_uris_json, enabled, created_at
		 FROM authz_trust_policies
		 WHERE tenant_id=? AND route_id=? AND enabled=1 AND revoked_at IS NULL
		 ORDER BY created_at ASC, id ASC`,
		tenant, route,
	)
	if err != nil {
		return nil, fmt.Errorf("authz: list trust policies: %w", err)
	}
	defer rows.Close()
	out := make([]ClientTrustPolicy, 0)
	for rows.Next() {
		var (
			p         ClientTrustPolicy
			urisJSON  string
			enabled   int
			createdAt string
		)
		if err := rows.Scan(&p.ID, &p.TenantID, &p.RouteID, &p.OwnerKeyID, &p.Kind, &urisJSON, &enabled, &createdAt); err != nil {
			return nil, fmt.Errorf("authz: scan trust policy: %w", err)
		}
		p.Enabled = enabled != 0
		_ = json.Unmarshal([]byte(urisJSON), &p.RedirectURIs)
		if t, err := time.Parse(time.RFC3339Nano, createdAt); err == nil {
			p.CreatedAt = t
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// RevokeTrustPolicy revokes active trust policies on (tenant, route) matching
// either exact policy ID or policy kind (e.g. "chatgpt"), and atomically
// revokes every grant and opaque refresh lineage derived from those policies
// while leaving separately authorized grants intact (OCL-006).
func (s *SQLStore) RevokeTrustPolicy(tenant, route, idOrKind string) (int, error) {
	return s.RevokeTrustPolicyAuthorized(PublicationMutationAuthority{
		TenantID: tenant,
		RouteID:  route,
	}, idOrKind)
}

// RevokeTrustPolicyAuthorized validates ownership inside the same transaction
// that revokes matching trust policies and dependent grants (OCL-R16-007).
func (s *SQLStore) RevokeTrustPolicyAuthorized(auth PublicationMutationAuthority, idOrKind string) (int, error) {
	tenant, route := auth.TenantID, auth.RouteID
	if idOrKind == "" {
		return 0, fmt.Errorf("%w: policy id or kind is required", ErrInvalidInput)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("%w: revoke trust policy tx: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()
	if err := verifyPublicationAuthorityInTx(tx, auth); err != nil {
		return 0, err
	}

	rows, err := tx.Query(
		`SELECT id FROM authz_trust_policies
		 WHERE tenant_id=? AND route_id=? AND revoked_at IS NULL AND (id=? OR kind=?)`,
		tenant, route, idOrKind, idOrKind,
	)
	if err != nil {
		return 0, fmt.Errorf("authz: find trust policies: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, fmt.Errorf("authz: scan trust policy id: %w", err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("authz: read trust policies: %w", err)
	}
	if len(ids) == 0 {
		return 0, nil
	}

	res, err := tx.Exec(
		`UPDATE authz_trust_policies
		 SET enabled=0, revoked_at=?
		 WHERE tenant_id=? AND route_id=? AND revoked_at IS NULL AND (id=? OR kind=?)`,
		now, tenant, route, idOrKind, idOrKind,
	)
	if err != nil {
		return 0, fmt.Errorf("authz: revoke trust policy: %w", err)
	}
	n, _ := res.RowsAffected()

	for _, polID := range ids {
		if _, err := tx.Exec(
			`UPDATE authz_opaque_refresh
			 SET revoked_at=?
			 WHERE tenant_id=? AND route_id=? AND revoked_at IS NULL
			   AND client_id IN (
			     SELECT client_id FROM authz_grants
			     WHERE tenant_id=? AND route_id=? AND trust_policy_id=? AND status<>'revoked'
			   )`,
			now, tenant, route, tenant, route, polID,
		); err != nil {
			return 0, fmt.Errorf("authz: revoke dependent opaque refresh tokens: %w", err)
		}
		if _, err := tx.Exec(
			`UPDATE authz_grants
			 SET status='revoked', updated_at=?
			 WHERE tenant_id=? AND route_id=? AND trust_policy_id=? AND status<>'revoked'`,
			now, tenant, route, polID,
		); err != nil {
			return 0, fmt.Errorf("authz: revoke dependent grants: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("authz: commit revoke trust policy: %w", err)
	}
	return int(n), nil
}

// SetVisitorAuthPolicy persists or updates a route's visitor auth policy (OCL-005).
// Every write atomically increments revision so in-flight OIDC transactions
// bound to a superseded policy revision fail closed, and seals client_secret
// with AES-256-GCM when a secret key is configured.
func (s *SQLStore) SetVisitorAuthPolicy(p VisitorAuthPolicy) error {
	return s.SetVisitorAuthPolicyAuthorized(PublicationMutationAuthority{
		TenantID: p.TenantID,
		RouteID:  p.RouteID,
	}, p)
}

// SetVisitorAuthPolicyAuthorized validates ownership inside the same
// transaction that persists the visitor auth policy (OCL-R16-007).
func (s *SQLStore) SetVisitorAuthPolicyAuthorized(auth PublicationMutationAuthority, p VisitorAuthPolicy) error {
	if auth.TenantID != "" {
		p.TenantID = auth.TenantID
	}
	if auth.RouteID != "" {
		p.RouteID = auth.RouteID
	}
	clean, err := ValidateVisitorAuthPolicy(p)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	subsJSON, err := json.Marshal(clean.AllowedSubjects)
	if err != nil {
		return fmt.Errorf("%w: marshal allowed_subjects: %v", ErrInvalidInput, err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	enabled := 0
	if clean.Enabled {
		enabled = 1
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("%w: set visitor policy tx: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()
	if err := verifyPublicationAuthorityInTx(tx, auth); err != nil {
		return err
	}

	var (
		prevRev      int64
		prevIssuer   string
		prevClientID string
		prevSecret   string
	)
	err = tx.QueryRow(
		`SELECT revision, issuer, client_id, client_secret
		 FROM authz_visitor_policies WHERE tenant_id=? AND route_id=?`,
		clean.TenantID, clean.RouteID,
	).Scan(&prevRev, &prevIssuer, &prevClientID, &prevSecret)
	if err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("authz: read existing visitor auth policy: %w", err)
	}
	nextRev := prevRev + 1
	if nextRev < 1 {
		nextRev = 1
	}
	storedSecret := ""
	if clean.Mode == VisitorAuthModeFederated {
		if clean.ClientSecret != "" {
			sealed, serr := SealVisitorSecret(s.secretKey, clean.TenantID, clean.RouteID, clean.Issuer, clean.ClientID, clean.ClientSecret)
			if serr != nil {
				return serr
			}
			storedSecret = sealed
		} else if err == nil && prevIssuer == clean.Issuer && prevClientID == clean.ClientID {
			// Preserve existing secret across subject/policy updates for the same IdP app.
			storedSecret = prevSecret
		}
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_visitor_policies(
		   tenant_id, route_id, mode, issuer, client_id, client_secret,
		   allowed_subjects_json, client_policy, enabled, revision, created_at, updated_at, revoked_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,NULL)
		 ON CONFLICT(tenant_id, route_id)
		 DO UPDATE SET mode=excluded.mode, issuer=excluded.issuer, client_id=excluded.client_id,
		   client_secret=excluded.client_secret, allowed_subjects_json=excluded.allowed_subjects_json,
		   client_policy=excluded.client_policy, enabled=excluded.enabled, revision=excluded.revision,
		   updated_at=excluded.updated_at, revoked_at=NULL`,
		clean.TenantID, clean.RouteID, clean.Mode, clean.Issuer, clean.ClientID, storedSecret,
		string(subsJSON), clean.ClientPolicy, enabled, nextRev, now, now,
	); err != nil {
		return fmt.Errorf("authz: set visitor auth policy: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("authz: commit visitor auth policy: %w", err)
	}
	return nil
}

// GetVisitorAuthPolicy loads the active, unrevoked visitor auth policy for (tenant, route).
func (s *SQLStore) GetVisitorAuthPolicy(tenant, route string) (*VisitorAuthPolicy, error) {
	var (
		p            VisitorAuthPolicy
		subsJSON     string
		enabled      int
		storedSecret string
		createdAt    string
		updatedAt    string
	)
	err := s.db.QueryRow(
		`SELECT tenant_id, route_id, mode, issuer, client_id, client_secret,
		        allowed_subjects_json, client_policy, enabled, revision, created_at, updated_at
		 FROM authz_visitor_policies
		 WHERE tenant_id=? AND route_id=? AND enabled=1 AND revoked_at IS NULL`,
		tenant, route,
	).Scan(&p.TenantID, &p.RouteID, &p.Mode, &p.Issuer, &p.ClientID, &storedSecret,
		&subsJSON, &p.ClientPolicy, &enabled, &p.Revision, &createdAt, &updatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("authz: get visitor auth policy: %w", err)
	}
	secret, serr := OpenVisitorSecret(s.secretKey, p.TenantID, p.RouteID, p.Issuer, p.ClientID, storedSecret)
	if serr != nil {
		return nil, serr
	}
	p.ClientSecret = secret
	p.Enabled = enabled != 0
	_ = json.Unmarshal([]byte(subsJSON), &p.AllowedSubjects)
	p.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAt)
	return &p, nil
}

// RevokeVisitorAuthPolicy disables the route's visitor auth policy and
// atomically revokes dependent federated grants and opaque refresh tokens.
func (s *SQLStore) RevokeVisitorAuthPolicy(tenant, route string) (int, error) {
	return s.RevokeVisitorAuthPolicyAuthorized(PublicationMutationAuthority{
		TenantID: tenant,
		RouteID:  route,
	})
}

// RevokeVisitorAuthPolicyAuthorized validates ownership inside the same
// transaction that revokes the visitor auth policy and dependent federated
// grants (OCL-R16-007).
func (s *SQLStore) RevokeVisitorAuthPolicyAuthorized(auth PublicationMutationAuthority) (int, error) {
	tenant, route := auth.TenantID, auth.RouteID
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("%w: revoke visitor policy tx: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()
	if err := verifyPublicationAuthorityInTx(tx, auth); err != nil {
		return 0, err
	}
	res, err := tx.Exec(
		`UPDATE authz_visitor_policies SET enabled=0, revoked_at=?, updated_at=?
		 WHERE tenant_id=? AND route_id=? AND revoked_at IS NULL`,
		now, now, tenant, route,
	)
	if err != nil {
		return 0, fmt.Errorf("authz: revoke visitor policy: %w", err)
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		if _, err := tx.Exec(
			`UPDATE authz_opaque_refresh
			 SET revoked_at=?
			 WHERE tenant_id=? AND route_id=? AND revoked_at IS NULL
			   AND client_id IN (
			     SELECT client_id FROM authz_grants
			     WHERE tenant_id=? AND route_id=? AND auth_method=? AND status<>'revoked'
			   )`,
			now, tenant, route, tenant, route, GrantMethodFederatedOIDC,
		); err != nil {
			return 0, fmt.Errorf("authz: revoke federated opaque refresh: %w", err)
		}
		if _, err := tx.Exec(
			`UPDATE authz_grants SET status='revoked', updated_at=?
			 WHERE tenant_id=? AND route_id=? AND auth_method=? AND status<>'revoked'`,
			now, tenant, route, GrantMethodFederatedOIDC,
		); err != nil {
			return 0, fmt.Errorf("authz: revoke federated grants: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("authz: commit revoke visitor policy: %w", err)
	}
	return int(n), nil
}
func (s *SQLStore) CreateOIDCTransaction(t OIDCTransaction) error {
	if t.State == "" || t.Nonce == "" {
		return fmt.Errorf("authz: oidc transaction requires state and nonce")
	}
	if _, err := s.db.Exec(
		`INSERT INTO authz_oidc_tx(
		   state, nonce, pkce_verifier, client_id, tenant_id, route_id,
		   redirect_uri, code_challenge, client_state, resource, scope,
		   trust_policy_id, visitor_policy_revision, expires_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.State, t.Nonce, t.PKCEVerifier, t.ClientID, t.Tenant, t.Route,
		t.RedirectURI, t.CodeChallenge, t.ClientState, t.Resource, t.Scope,
		t.TrustPolicyID, t.PolicyRevision, t.ExpiresAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return fmt.Errorf("authz: create oidc tx: %w", err)
	}
	return nil
}
func (s *SQLStore) ConsumeOIDCTransaction(state, expectedTenant, expectedRoute string) (*OIDCTransaction, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("authz: consume oidc tx: %w", err)
	}
	defer tx.Rollback()
	var (
		t        OIDCTransaction
		expires  string
		consumed sql.NullString
	)
	err = tx.QueryRow(
		`SELECT state, nonce, pkce_verifier, client_id, tenant_id, route_id,
		        redirect_uri, code_challenge, client_state, resource, scope,
		        trust_policy_id, visitor_policy_revision, expires_at, consumed_at
		 FROM authz_oidc_tx WHERE state=?`,
		state,
	).Scan(&t.State, &t.Nonce, &t.PKCEVerifier, &t.ClientID, &t.Tenant, &t.Route,
		&t.RedirectURI, &t.CodeChallenge, &t.ClientState, &t.Resource, &t.Scope,
		&t.TrustPolicyID, &t.PolicyRevision, &expires, &consumed)
	if err != nil {
		return nil, fmt.Errorf("authz: unknown oidc transaction state")
	}
	if t.Tenant != expectedTenant || t.Route != expectedRoute {
		return nil, fmt.Errorf("authz: oidc transaction is not bound to this route")
	}
	if consumed.Valid {
		return nil, fmt.Errorf("authz: oidc transaction already consumed")
	}
	t.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expires)
	if t.ExpiresAt.IsZero() || time.Now().After(t.ExpiresAt) {
		return nil, fmt.Errorf("authz: oidc transaction expired")
	}
	now := time.Now().UTC()
	if _, err := tx.Exec(`UPDATE authz_oidc_tx SET consumed_at=? WHERE state=?`, now.Format(time.RFC3339Nano), state); err != nil {
		return nil, fmt.Errorf("authz: consume oidc tx: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("authz: commit consume oidc tx: %w", err)
	}
	t.ConsumedAt = &now
	return &t, nil
}
func (s *SQLStore) CountPendingOIDCTransactions(tenant, route string) (int, error) {
	var n int
	if err := s.db.QueryRow(
		`SELECT COUNT(1) FROM authz_oidc_tx
		 WHERE tenant_id=? AND route_id=? AND consumed_at IS NULL AND expires_at > ?`,
		tenant, route, time.Now().UTC().Format(time.RFC3339Nano),
	).Scan(&n); err != nil {
		return 0, fmt.Errorf("authz: count oidc tx: %w", err)
	}
	return n, nil
}

// MatchTrustPolicy returns the first active trust policy on (tenant, route)
// whose RedirectURIs set exactly equals redirectURIs.
func (s *SQLStore) MatchTrustPolicy(tenant, route string, redirectURIs []string) (*ClientTrustPolicy, error) {
	policies, err := s.ListTrustPolicies(tenant, route)
	if err != nil {
		return nil, err
	}
	for i := range policies {
		if ExactRedirectURISetEqual(policies[i].RedirectURIs, redirectURIs) {
			cp := policies[i]
			cp.RedirectURIs = append([]string(nil), policies[i].RedirectURIs...)
			return &cp, nil
		}
	}
	return nil, nil
}
