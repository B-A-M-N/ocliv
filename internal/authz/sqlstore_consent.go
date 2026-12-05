package authz

import (
	"crypto/subtle"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// CreateConsent stores a one-time consent challenge, including the
// canonical resource and optional hashed browser completion proof so the
// completion step can rebind every field of the transaction (OCL-PAIR-005).
func (s *SQLStore) CreateConsent(c Consent) error {
	if c.Challenge == "" {
		return fmt.Errorf("authz: consent challenge is required")
	}
	scope := c.Scope
	if scope == "" {
		scope = "mcp:tools offline_access"
	}
	if _, err := s.db.Exec(
		`INSERT INTO authz_consent(challenge, client_id, tenant_id, route_id, redirect_uri,
		   code_challenge, state, resource, scope, browser_proof_hash, expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		c.Challenge, c.ClientID, c.Tenant, c.Route, c.RedirectURI,
		c.CodeChallenge, c.State, c.Resource, scope, c.BrowserProofHash, c.ExpiresAt.UTC().Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("authz: create consent: %w", err)
	}
	return nil
}

// CountPendingConsents reports unconsumed, unexpired challenges for a route.
func (s *SQLStore) CountPendingConsents(tenant, route string) (int, error) {
	var n int
	if err := s.db.QueryRow(
		`SELECT COUNT(1) FROM authz_consent
		 WHERE tenant_id=? AND route_id=? AND consumed_at IS NULL AND expires_at > ?`,
		tenant, route, time.Now().UTC().Format(time.RFC3339Nano)).Scan(&n); err != nil {
		return 0, fmt.Errorf("authz: count consents: %w", err)
	}
	return n, nil
}

// PruneAuthzExpired deletes lifecycle-expired authorization rows. Codes and
// challenges go once consumed or expired; revocations are retained for
// DefaultRevocationRetention (far beyond any token lifetime) so a pruned
// row can never resurrect access.
func (s *SQLStore) PruneAuthzExpired(now time.Time) error {
	nowStr := now.UTC().Format(time.RFC3339Nano)
	revCutoff := now.UTC().Add(-DefaultRevocationRetention).Format(time.RFC3339Nano)
	if _, err := s.db.Exec(
		`DELETE FROM authz_codes WHERE consumed_at IS NOT NULL OR expires_at < ?`, nowStr); err != nil {
		return fmt.Errorf("authz: prune codes: %w", err)
	}
	if _, err := s.db.Exec(
		`DELETE FROM authz_consent WHERE consumed_at IS NOT NULL OR expires_at < ?`, nowStr); err != nil {
		return fmt.Errorf("authz: prune consents: %w", err)
	}
	if _, err := s.db.Exec(
		`DELETE FROM authz_oidc_tx WHERE consumed_at IS NOT NULL OR expires_at < ?`, nowStr); err != nil {
		return fmt.Errorf("authz: prune oidc tx: %w", err)
	}
	if _, err := s.db.Exec(
		`DELETE FROM authz_revocations WHERE revoked_at < ?`, revCutoff); err != nil {
		return fmt.Errorf("authz: prune revocations: %w", err)
	}
	obsCutoff := now.UTC().Add(-HostObservationRetention).Format(time.RFC3339Nano)
	if _, err := s.db.Exec(
		`DELETE FROM mcp_host_observations WHERE observed_at < ?`, obsCutoff); err != nil {
		return fmt.Errorf("authz: prune host observations: %w", err)
	}
	return nil
}

// ConsumeConsent atomically marks a challenge consumed and returns it.
func (s *SQLStore) ConsumeConsent(challenge string) (*Consent, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("authz: consent tx: %w", err)
	}
	defer tx.Rollback()
	var (
		c        Consent
		expires  string
		consumed sql.NullString
	)
	err = tx.QueryRow(
		`SELECT challenge, client_id, tenant_id, route_id, redirect_uri, code_challenge,
		        state, resource, scope, expires_at, consumed_at FROM authz_consent WHERE challenge=?`,
		challenge).
		Scan(&c.Challenge, &c.ClientID, &c.Tenant, &c.Route, &c.RedirectURI,
			&c.CodeChallenge, &c.State, &c.Resource, &c.Scope, &expires, &consumed)
	if err != nil {
		return nil, fmt.Errorf("authz: unknown consent challenge: %w", err)
	}
	c.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expires)
	if c.ExpiresAt.IsZero() || time.Now().After(c.ExpiresAt) {
		return nil, fmt.Errorf("authz: consent challenge expired")
	}
	if consumed.Valid {
		return nil, fmt.Errorf("authz: consent challenge already used")
	}
	if _, err := tx.Exec(
		`UPDATE authz_consent SET consumed_at=? WHERE challenge=?`,
		time.Now().UTC().Format(time.RFC3339Nano), challenge); err != nil {
		return nil, fmt.Errorf("authz: consume consent: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("authz: consent commit: %w", err)
	}
	now := time.Now()
	c.ConsumedAt = &now
	return &c, nil
}

// ListPendingConsents returns unconsumed, unexpired, pending consent
// transactions for (tenant, route), newest first.
func (s *SQLStore) ListPendingConsents(tenant, route string) ([]Consent, error) {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	rows, err := s.db.Query(
		`SELECT co.challenge, co.client_id, COALESCE(cl.name, ''), co.tenant_id, co.route_id,
		        co.redirect_uri, co.code_challenge, co.state, co.resource, co.scope,
		        co.decision, co.expires_at
		 FROM authz_consent co
		 LEFT JOIN authz_clients cl ON cl.id = co.client_id
		 WHERE co.tenant_id=? AND co.route_id=? AND co.consumed_at IS NULL
		   AND co.decision='pending' AND co.expires_at > ?
		 ORDER BY co.expires_at DESC`,
		tenant, route, nowStr,
	)
	if err != nil {
		return nil, fmt.Errorf("authz: list pending consents: %w", err)
	}
	defer rows.Close()
	out := make([]Consent, 0)
	for rows.Next() {
		var c Consent
		var expires string
		if err := rows.Scan(&c.Challenge, &c.ClientID, &c.ClientName, &c.Tenant, &c.Route,
			&c.RedirectURI, &c.CodeChallenge, &c.State, &c.Resource, &c.Scope,
			&c.Decision, &expires); err != nil {
			return nil, fmt.Errorf("authz: scan pending consent: %w", err)
		}
		c.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expires)
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetConsentStatus returns the current state of a consent challenge scoped to
// (tenant, route) without consuming it.
func (s *SQLStore) GetConsentStatus(challenge, tenant, route string) (*Consent, error) {
	var (
		c        Consent
		expires  string
		consumed sql.NullString
		decided  sql.NullString
	)
	err := s.db.QueryRow(
		`SELECT challenge, client_id, tenant_id, route_id, redirect_uri, code_challenge,
		        state, resource, scope, decision, decided_at, decided_by_key_id, expires_at, consumed_at
		 FROM authz_consent WHERE challenge=? AND tenant_id=? AND route_id=?`,
		challenge, tenant, route,
	).Scan(&c.Challenge, &c.ClientID, &c.Tenant, &c.Route, &c.RedirectURI, &c.CodeChallenge,
		&c.State, &c.Resource, &c.Scope, &c.Decision, &decided, &c.DecidedByKeyID, &expires, &consumed)
	if err != nil {
		return nil, fmt.Errorf("authz: unknown consent challenge")
	}
	c.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expires)
	if consumed.Valid {
		t, _ := time.Parse(time.RFC3339Nano, consumed.String)
		c.ConsumedAt = &t
	}
	if decided.Valid {
		t, _ := time.Parse(time.RFC3339Nano, decided.String)
		c.DecidedAt = &t
	}
	if c.Decision == "" {
		c.Decision = "pending"
	}
	return &c, nil
}

// DecideConsentTransaction atomically approves or denies one pending consent
// transaction on behalf of the authenticated publisher operator (Ed25519 keyID).
// Approval activates the durable grant (auth_method='operator_tx', skip_pairing=0)
// in the same SQLite transaction without issuing or copying pairing secrets.
func (s *SQLStore) DecideConsentTransaction(challenge, tenant, route, operatorKeyID string, approve bool) (*Consent, error) {
	return s.decideConsentTransaction(nil, challenge, tenant, route, operatorKeyID, approve)
}

// DecideConsentTransactionAuthorized verifies live publication ownership inside
// the same SQLite transaction as the consent decision (OCL-PAIR-007).
func (s *SQLStore) DecideConsentTransactionAuthorized(auth PublicationMutationAuthority, challenge, operatorKeyID string, approve bool) (*Consent, error) {
	if auth.TenantID == "" || auth.RouteID == "" || auth.OwnerKeyID == "" {
		return nil, fmt.Errorf("%w: tenant, route, and owner key required", ErrPublicationNotFound)
	}
	if operatorKeyID == "" {
		operatorKeyID = auth.OwnerKeyID
	}
	return s.decideConsentTransaction(&auth, challenge, auth.TenantID, auth.RouteID, operatorKeyID, approve)
}

func (s *SQLStore) decideConsentTransaction(auth *PublicationMutationAuthority, challenge, tenant, route, operatorKeyID string, approve bool) (*Consent, error) {
	if challenge == "" || tenant == "" || route == "" {
		return nil, fmt.Errorf("authz: challenge, tenant, and route are required")
	}
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("authz: decide consent tx: %w", err)
	}
	defer tx.Rollback()

	if auth != nil {
		if aerr := verifyPublicationAuthorityInTx(tx, *auth); aerr != nil {
			return nil, aerr
		}
	}

	var fedCount int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_visitor_policies
		 WHERE tenant_id=? AND route_id=? AND mode='federated' AND enabled=1 AND revoked_at IS NULL`,
		tenant, route,
	).Scan(&fedCount); err != nil {
		return nil, fmt.Errorf("authz: check visitor auth policy: %w", err)
	}
	if fedCount > 0 {
		return nil, fmt.Errorf("%w: native consent decision prohibited on federated route", ErrFederatedPolicyRequired)
	}

	var (
		c        Consent
		expires  string
		consumed sql.NullString
	)
	err = tx.QueryRow(
		`SELECT challenge, client_id, tenant_id, route_id, redirect_uri, code_challenge,
		        state, resource, scope, decision, expires_at, consumed_at
		 FROM authz_consent WHERE challenge=? AND tenant_id=? AND route_id=?`,
		challenge, tenant, route,
	).Scan(&c.Challenge, &c.ClientID, &c.Tenant, &c.Route, &c.RedirectURI, &c.CodeChallenge,
		&c.State, &c.Resource, &c.Scope, &c.Decision, &expires, &consumed)
	if err != nil {
		return nil, fmt.Errorf("authz: unknown consent challenge")
	}
	if consumed.Valid {
		return nil, fmt.Errorf("authz: consent challenge already consumed")
	}
	c.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expires)
	if c.ExpiresAt.IsZero() || now.After(c.ExpiresAt) {
		return nil, fmt.Errorf("authz: consent challenge expired")
	}
	if c.Decision != "" && c.Decision != "pending" {
		return nil, fmt.Errorf("authz: consent challenge already %s", c.Decision)
	}

	var (
		cName    string
		cTenant  string
		cRoute   string
		cRevoked sql.NullString
	)
	if err := tx.QueryRow(
		`SELECT name, tenant_id, route_id, revoked_at FROM authz_clients WHERE id=?`,
		c.ClientID,
	).Scan(&cName, &cTenant, &cRoute, &cRevoked); err != nil || cRevoked.Valid || cTenant != tenant || (cRoute != "" && cRoute != route) {
		return nil, fmt.Errorf("authz: client %q is unknown or revoked", c.ClientID)
	}

	decision := "denied"
	if approve {
		decision = "approved"
		// OCL-PAIR-008: Load publication policy via strict canonical decoder so
		// corrupt policy rows fail closed instead of falling back to defaults.
		pubPol, perr := loadPublicationPolicyInTx(tx, tenant, route)
		if perr != nil {
			return nil, fmt.Errorf("authz: check publication policy: %w", perr)
		}
		pubAllowed := pubPol.EffectiveAllowedScopes()
		approvedScopes := ParseScopeString(c.Scope)
		if len(approvedScopes) == 0 {
			return nil, fmt.Errorf("%w: consent transaction has no requested scopes", ErrInvalidInput)
		}
		if ok, bad := ScopeSubset(approvedScopes, pubAllowed); !ok {
			return nil, fmt.Errorf("authz: consent scope %q is no longer permitted by publication authority policy", bad)
		}
		var status, existingScopes string
		gerr := tx.QueryRow(
			`SELECT status, allowed_scopes FROM authz_grants WHERE client_id=? AND tenant_id=? AND route_id=?`,
			c.ClientID, tenant, route,
		).Scan(&status, &existingScopes)
		if gerr != nil && gerr != sql.ErrNoRows {
			return nil, fmt.Errorf("authz: check grant status: %w", gerr)
		}
		if gerr == nil && status == string(GrantRevoked) {
			return nil, fmt.Errorf("authz: grant for client %q route %q is revoked; revocation is terminal", c.ClientID, route)
		}
		// OCL-PAIR-008: First activation of a pending/absent grant grants ONLY
		// the exact transaction-approved scopes (never silently converting pending
		// default scopes into granted authority). For an already-active grant,
		// preserve previously authorized scopes plus expressly approved expansion,
		// intersected with current publication allowed scopes.
		var finalScopes []string
		if gerr == nil && status == string(GrantActive) {
			merged := NormalizeScopeList(append(ParseScopeString(existingScopes), approvedScopes...))
			for _, sc := range merged {
				if ok, _ := ScopeSubset([]string{sc}, pubAllowed); ok {
					finalScopes = append(finalScopes, sc)
				}
			}
		} else {
			finalScopes = approvedScopes
		}
		if len(finalScopes) == 0 {
			finalScopes = approvedScopes
		}
		scopeStr := strings.Join(finalScopes, " ")
		res, err := tx.Exec(
			`INSERT INTO authz_grants(client_id, tenant_id, route_id, status, created_at, updated_at, skip_pairing, auth_method, allowed_scopes)
			 VALUES(?,?,?,?,?,?,0,?,?)
			 ON CONFLICT(client_id, tenant_id, route_id)
			 DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at,
			   skip_pairing=0, auth_method=excluded.auth_method, allowed_scopes=excluded.allowed_scopes
			 WHERE authz_grants.status <> 'revoked'`,
			c.ClientID, tenant, route, string(GrantActive), nowStr, nowStr, GrantMethodOperatorTx, scopeStr,
		)
		if err != nil {
			return nil, fmt.Errorf("authz: activate operator_tx grant: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil, fmt.Errorf("authz: grant for client %q route %q is revoked; revocation is terminal", c.ClientID, route)
		}
	}

	res, err := tx.Exec(
		`UPDATE authz_consent SET decision=?, decided_at=?, decided_by_key_id=?
		 WHERE challenge=? AND tenant_id=? AND route_id=? AND consumed_at IS NULL AND decision='pending'`,
		decision, nowStr, operatorKeyID, challenge, tenant, route,
	)
	if err != nil {
		return nil, fmt.Errorf("authz: record consent decision: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, fmt.Errorf("authz: consent challenge already decided or consumed")
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("authz: commit consent decision: %w", err)
	}
	c.ClientName = cName
	c.Decision = decision
	c.DecidedAt = &now
	c.DecidedByKeyID = operatorKeyID
	return &c, nil
}

// ConsumeDecidedConsent atomically consumes an approved or denied consent
// transaction scoped to (tenant, route) so it can complete at most once.
func (s *SQLStore) ConsumeDecidedConsent(challenge, expectedTenant, expectedRoute string) (*Consent, error) {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("authz: consume decided consent tx: %w", err)
	}
	defer tx.Rollback()
	var (
		c        Consent
		expires  string
		consumed sql.NullString
		decided  sql.NullString
	)
	err = tx.QueryRow(
		`SELECT challenge, client_id, tenant_id, route_id, redirect_uri, code_challenge,
		        state, resource, scope, decision, decided_at, decided_by_key_id, expires_at, consumed_at
		 FROM authz_consent WHERE challenge=? AND tenant_id=? AND route_id=?`,
		challenge, expectedTenant, expectedRoute,
	).Scan(&c.Challenge, &c.ClientID, &c.Tenant, &c.Route, &c.RedirectURI, &c.CodeChallenge,
		&c.State, &c.Resource, &c.Scope, &c.Decision, &decided, &c.DecidedByKeyID, &expires, &consumed)
	if err != nil {
		return nil, fmt.Errorf("authz: unknown consent challenge")
	}
	if consumed.Valid {
		return nil, fmt.Errorf("authz: consent challenge already consumed")
	}
	c.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expires)
	if c.ExpiresAt.IsZero() || now.After(c.ExpiresAt) {
		return nil, fmt.Errorf("authz: consent challenge expired")
	}
	if c.Decision != "approved" && c.Decision != "denied" {
		return nil, fmt.Errorf("authz: consent challenge is still pending operator decision")
	}
	res, err := tx.Exec(
		`UPDATE authz_consent SET consumed_at=? WHERE challenge=? AND consumed_at IS NULL`,
		nowStr, challenge,
	)
	if err != nil {
		return nil, fmt.Errorf("authz: consume decided consent: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, fmt.Errorf("authz: consent challenge already consumed")
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("authz: commit consume decided consent: %w", err)
	}
	c.ConsumedAt = &now
	if decided.Valid {
		t, _ := time.Parse(time.RFC3339Nano, decided.String)
		c.DecidedAt = &t
	}
	return &c, nil
}

// CompleteApprovedConsentWithCode atomically verifies browser completion proof
// (OCL-PAIR-005), non-federated visitor policy, live client/grant/publication
// scope authority, consumes the decided consent, and—when approved—persists
// preparedCode in ONE SQLite transaction (OCL-PAIR-006). If persistence fails
// at any point, neither consent consumption nor code creation survives.
func (s *SQLStore) CompleteApprovedConsentWithCode(challenge, expectedTenant, expectedRoute, browserProofHash string, preparedCode Code) (*Consent, error) {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("authz: complete consent tx: %w", err)
	}
	defer tx.Rollback()

	var fedCount int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_visitor_policies
		 WHERE tenant_id=? AND route_id=? AND mode='federated' AND enabled=1 AND revoked_at IS NULL`,
		expectedTenant, expectedRoute,
	).Scan(&fedCount); err != nil {
		return nil, fmt.Errorf("authz: check visitor auth policy: %w", err)
	}
	if fedCount > 0 {
		return nil, fmt.Errorf("%w: route requires federated visitor authentication", ErrFederatedPolicyRequired)
	}

	var (
		c        Consent
		expires  string
		consumed sql.NullString
		decided  sql.NullString
	)
	err = tx.QueryRow(
		`SELECT challenge, client_id, tenant_id, route_id, redirect_uri, code_challenge,
		        state, resource, scope, decision, decided_at, decided_by_key_id,
		        browser_proof_hash, expires_at, consumed_at
		 FROM authz_consent WHERE challenge=? AND tenant_id=? AND route_id=?`,
		challenge, expectedTenant, expectedRoute,
	).Scan(&c.Challenge, &c.ClientID, &c.Tenant, &c.Route, &c.RedirectURI, &c.CodeChallenge,
		&c.State, &c.Resource, &c.Scope, &c.Decision, &decided, &c.DecidedByKeyID,
		&c.BrowserProofHash, &expires, &consumed)
	if err != nil {
		return nil, fmt.Errorf("authz: unknown consent challenge")
	}
	if consumed.Valid {
		return nil, fmt.Errorf("authz: consent challenge already consumed")
	}
	c.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expires)
	if c.ExpiresAt.IsZero() || now.After(c.ExpiresAt) {
		return nil, fmt.Errorf("authz: consent challenge expired")
	}
	if c.Decision != "approved" && c.Decision != "denied" {
		return nil, fmt.Errorf("authz: consent challenge is still pending operator decision")
	}
	if c.BrowserProofHash != "" {
		if len(browserProofHash) == 0 || subtle.ConstantTimeCompare([]byte(browserProofHash), []byte(c.BrowserProofHash)) != 1 {
			return nil, ErrBrowserProofMismatch
		}
	}

	if c.Decision == "approved" {
		scope := strings.TrimSpace(c.Scope)
		if scope == "" {
			scope = "mcp:tools offline_access"
		}
		if aerr := validateLiveAuthorityInTx(tx, c.ClientID, expectedTenant, expectedRoute, scope); aerr != nil {
			return nil, aerr
		}
		if preparedCode.Code == "" {
			return nil, fmt.Errorf("%w: prepared authorization code is required", ErrInvalidInput)
		}
		preparedCode.ClientID = c.ClientID
		preparedCode.Tenant = expectedTenant
		preparedCode.Route = expectedRoute
		preparedCode.RedirectURI = c.RedirectURI
		preparedCode.Challenge = c.CodeChallenge
		if preparedCode.ChallengeMethod == "" {
			preparedCode.ChallengeMethod = "S256"
		}
		preparedCode.Scope = scope
	}

	res, err := tx.Exec(
		`UPDATE authz_consent SET consumed_at=? WHERE challenge=? AND consumed_at IS NULL`,
		nowStr, challenge,
	)
	if err != nil {
		return nil, fmt.Errorf("authz: consume decided consent: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, fmt.Errorf("authz: consent challenge already consumed")
	}
	if c.Decision == "approved" {
		if _, err := tx.Exec(
			`INSERT INTO authz_codes(code, client_id, tenant_id, route_id, redirect_uri,
			   challenge, challenge_method, scope, expires_at) VALUES(?,?,?,?,?,?,?,?,?)`,
			preparedCode.Code, preparedCode.ClientID, preparedCode.Tenant, preparedCode.Route,
			preparedCode.RedirectURI, preparedCode.Challenge, preparedCode.ChallengeMethod,
			preparedCode.Scope, preparedCode.ExpiresAt.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return nil, fmt.Errorf("authz: persist authorization code: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("authz: commit consent completion: %w", err)
	}
	c.ConsumedAt = &now
	if decided.Valid {
		t, _ := time.Parse(time.RFC3339Nano, decided.String)
		c.DecidedAt = &t
	}
	return &c, nil
}
