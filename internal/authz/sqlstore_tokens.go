package authz

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// decodeOpaqueRefreshRow is the single cohesive decoder and integrity
// validator for stored authz_opaque_refresh rows across lookup, rotation, and
// extension (OCL-R10-011).
func decodeOpaqueRefreshRow(
	r *OpaqueRefresh,
	expStr, absExpStr, lastUsedStr string,
	revokedStr sql.NullString,
) error {
	if strings.TrimSpace(r.TokenHash) == "" || strings.TrimSpace(r.ClientID) == "" ||
		strings.TrimSpace(r.Tenant) == "" || strings.TrimSpace(r.Route) == "" {
		return fmt.Errorf("authz: corrupt opaque refresh identity fields")
	}
	if strings.TrimSpace(r.Scope) == "" {
		return fmt.Errorf("authz: corrupt opaque refresh missing scope")
	}
	var err error
	if r.ExpiresAt, err = time.Parse(time.RFC3339Nano, expStr); err != nil || r.ExpiresAt.IsZero() {
		return fmt.Errorf("authz: corrupt opaque refresh expires_at: %w", err)
	}
	if r.AbsoluteExpiresAt, err = time.Parse(time.RFC3339Nano, absExpStr); err != nil || r.AbsoluteExpiresAt.IsZero() {
		return fmt.Errorf("authz: corrupt opaque refresh absolute_expires_at: %w", err)
	}
	if r.ExpiresAt.After(r.AbsoluteExpiresAt) {
		return fmt.Errorf("authz: corrupt opaque refresh timestamp ordering (expires_at > absolute_expires_at)")
	}
	if r.LastUsedAt, err = time.Parse(time.RFC3339Nano, lastUsedStr); err != nil || r.LastUsedAt.IsZero() {
		return fmt.Errorf("authz: corrupt opaque refresh last_used_at: %w", err)
	}
	if revokedStr.Valid {
		t, perr := time.Parse(time.RFC3339Nano, revokedStr.String)
		if perr != nil || t.IsZero() {
			return fmt.Errorf("authz: corrupt opaque refresh revoked_at: %w", perr)
		}
		r.RevokedAt = &t
	} else {
		r.RevokedAt = nil
	}
	return nil
}

// decodeAuthCodeRow is the single cohesive decoder and integrity validator for
// stored authz_codes rows across PeekCode, ConsumeCode, and
// ConsumeCodeWithOpaqueRefresh (OCL-R10-011).
func decodeAuthCodeRow(c *Code, expiresAtStr string, consumedStr sql.NullString) error {
	if strings.TrimSpace(c.Code) == "" || strings.TrimSpace(c.ClientID) == "" ||
		strings.TrimSpace(c.Tenant) == "" || strings.TrimSpace(c.Route) == "" {
		return fmt.Errorf("authz: corrupt authorization code identity fields")
	}
	if strings.TrimSpace(c.Scope) == "" {
		return fmt.Errorf("authz: corrupt authorization code missing scope")
	}
	exp, err := time.Parse(time.RFC3339Nano, expiresAtStr)
	if err != nil || exp.IsZero() {
		return fmt.Errorf("authz: corrupt authorization code expires_at: %w", err)
	}
	c.ExpiresAt = exp
	if consumedStr.Valid {
		ct, cerr := time.Parse(time.RFC3339Nano, consumedStr.String)
		if cerr != nil || ct.IsZero() {
			return fmt.Errorf("authz: corrupt authorization code consumed_at: %w", cerr)
		}
		c.ConsumedAt = &ct
	} else {
		c.ConsumedAt = nil
	}
	return nil
}

// CreateOpaqueRefresh persists a hashed opaque refresh token with its family_id.
func (s *SQLStore) CreateOpaqueRefresh(r OpaqueRefresh) error {
	_, err := s.db.Exec(
		`INSERT INTO authz_opaque_refresh(token_hash, family_id, client_id, tenant_id, route_id, scope, expires_at, absolute_expires_at, last_used_at)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		r.TokenHash, r.FamilyID, r.ClientID, r.Tenant, r.Route, r.Scope,
		r.ExpiresAt.UTC().Format(time.RFC3339Nano),
		r.AbsoluteExpiresAt.UTC().Format(time.RFC3339Nano),
		r.LastUsedAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("authz: create opaque refresh: %w", err)
	}
	return nil
}

// GetOpaqueRefresh looks up an opaque refresh token bound to client+tenant+route
// without mutating state, enabling pre-rotation scope validation and credential
// preparation before committing the atomic rotation.
func (s *SQLStore) GetOpaqueRefresh(tokenHash, clientID, tenant, route string) (*OpaqueRefresh, error) {
	var (
		r          OpaqueRefresh
		expStr     string
		absExpStr  string
		lastUsed   string
		revokedStr sql.NullString
	)
	err := s.db.QueryRow(
		`SELECT token_hash, family_id, client_id, tenant_id, route_id, scope, expires_at, absolute_expires_at, last_used_at, revoked_at
		 FROM authz_opaque_refresh WHERE token_hash=?`, tokenHash).
		Scan(&r.TokenHash, &r.FamilyID, &r.ClientID, &r.Tenant, &r.Route, &r.Scope, &expStr, &absExpStr, &lastUsed, &revokedStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: opaque refresh not found", ErrInvalidGrant)
		}
		return nil, fmt.Errorf("authz: opaque refresh lookup failed: %w", err)
	}
	if r.ClientID != clientID || r.Tenant != tenant || r.Route != route {
		return nil, fmt.Errorf("%w: opaque refresh binding mismatch", ErrInvalidGrant)
	}
	if derr := decodeOpaqueRefreshRow(&r, expStr, absExpStr, lastUsed, revokedStr); derr != nil {
		return nil, derr
	}
	return &r, nil
}

// RotateOpaqueRefresh atomically burns oldHash and inserts newHash for a
// public or confidential client. If oldHash was already revoked/rotated, it
// treats that as a replay and revokes the affected refresh family (OCL-PAIR-009)
// while preserving independent authorization families of unrelated sessions.
func (s *SQLStore) RotateOpaqueRefresh(oldHash, newHash, clientID, tenant, route, expectedScope string, now time.Time, extendBy time.Duration) (*OpaqueRefresh, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("authz: opaque refresh tx: %w", err)
	}
	defer tx.Rollback()
	var (
		r          OpaqueRefresh
		expStr     string
		absExpStr  string
		lastUsed   string
		revokedStr sql.NullString
	)
	err = tx.QueryRow(
		`SELECT token_hash, family_id, client_id, tenant_id, route_id, scope, expires_at, absolute_expires_at, last_used_at, revoked_at
		 FROM authz_opaque_refresh WHERE token_hash=?`, oldHash).
		Scan(&r.TokenHash, &r.FamilyID, &r.ClientID, &r.Tenant, &r.Route, &r.Scope, &expStr, &absExpStr, &lastUsed, &revokedStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: opaque refresh not found", ErrInvalidGrant)
		}
		return nil, fmt.Errorf("authz: opaque refresh lookup failed: %w", err)
	}
	if r.ClientID != clientID || r.Tenant != tenant || r.Route != route {
		return nil, fmt.Errorf("%w: opaque refresh binding mismatch", ErrInvalidGrant)
	}
	nowStr := now.UTC().Format(time.RFC3339Nano)
	revokeFamilyInTx := func() error {
		if r.FamilyID != "" {
			_, rerr := tx.Exec(
				`UPDATE authz_opaque_refresh SET revoked_at=? WHERE family_id=? AND client_id=? AND tenant_id=? AND route_id=? AND revoked_at IS NULL`,
				nowStr, r.FamilyID, clientID, tenant, route)
			return rerr
		}
		_, rerr := tx.Exec(
			`UPDATE authz_opaque_refresh SET revoked_at=? WHERE client_id=? AND tenant_id=? AND route_id=? AND revoked_at IS NULL`,
			nowStr, clientID, tenant, route)
		return rerr
	}
	if revokedStr.Valid {
		// Replay detected: durably revoke the affected refresh family (OCL-R6-009, OCL-PAIR-009).
		if rerr := revokeFamilyInTx(); rerr != nil {
			return nil, fmt.Errorf("authz: opaque refresh replay revocation exec failed: %w", rerr)
		}
		if cerr := tx.Commit(); cerr != nil {
			return nil, fmt.Errorf("authz: opaque refresh replay revocation commit failed: %w", cerr)
		}
		return nil, ErrRefreshReplay
	}
	if derr := decodeOpaqueRefreshRow(&r, expStr, absExpStr, lastUsed, revokedStr); derr != nil {
		return nil, derr
	}
	// OCL-R8-013, OCL-R14-001: Revalidate live client, grant (including
	// allowed_scopes), durable publication authority policy, federated visitor
	// policy, and trust policy inside the SAME SQLite transaction before rotating.
	if aerr := validateLiveAuthorityInTx(tx, clientID, tenant, route, r.Scope); aerr != nil {
		return nil, aerr
	}
	if now.After(r.ExpiresAt) || now.After(r.AbsoluteExpiresAt) {
		return nil, fmt.Errorf("%w: opaque refresh expired", ErrInvalidGrant)
	}
	// OCL-R9-012: Require nonempty exact canonical expectedScope for live rotation.
	if strings.TrimSpace(expectedScope) == "" || strings.TrimSpace(r.Scope) != strings.TrimSpace(expectedScope) {
		return nil, fmt.Errorf("%w: opaque refresh scope mismatch", ErrInvalidGrant)
	}
	res, err := tx.Exec(
		`UPDATE authz_opaque_refresh SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL`,
		nowStr, oldHash)
	if err != nil {
		return nil, fmt.Errorf("authz: burn opaque refresh: %w", err)
	}
	n, rerr := res.RowsAffected()
	if rerr != nil {
		return nil, fmt.Errorf("authz: burn opaque refresh rows affected: %w", rerr)
	}
	if n != 1 {
		if uerr := revokeFamilyInTx(); uerr != nil {
			return nil, fmt.Errorf("authz: concurrent replay revocation exec failed: %w", uerr)
		}
		if cerr := tx.Commit(); cerr != nil {
			return nil, fmt.Errorf("authz: concurrent replay revocation commit failed: %w", cerr)
		}
		return nil, ErrRefreshReplay
	}
	nextExp := now.Add(extendBy)
	if nextExp.After(r.AbsoluteExpiresAt) {
		nextExp = r.AbsoluteExpiresAt
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_opaque_refresh(token_hash, family_id, client_id, tenant_id, route_id, scope, expires_at, absolute_expires_at, last_used_at)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		newHash, r.FamilyID, clientID, tenant, route, r.Scope,
		nextExp.UTC().Format(time.RFC3339Nano),
		r.AbsoluteExpiresAt.UTC().Format(time.RFC3339Nano),
		nowStr); err != nil {
		return nil, fmt.Errorf("authz: insert rotated opaque refresh: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("authz: commit opaque refresh: %w", err)
	}
	return &OpaqueRefresh{
		TokenHash:         newHash,
		FamilyID:          r.FamilyID,
		ClientID:          clientID,
		Tenant:            tenant,
		Route:             route,
		Scope:             r.Scope,
		ExpiresAt:         nextExp,
		AbsoluteExpiresAt: r.AbsoluteExpiresAt,
		LastUsedAt:        now,
	}, nil
}

// ExtendOpaqueRefresh atomically validates an opaque refresh token for an
// explicitly configured google_confidential client and extends its sliding
// expiration bounded by absolute_expires_at without rotating the token.
func (s *SQLStore) ExtendOpaqueRefresh(tokenHash, clientID, tenant, route, expectedScope string, now time.Time, extendBy time.Duration) (*OpaqueRefresh, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("authz: extend opaque refresh tx: %w", err)
	}
	defer tx.Rollback()
	var (
		r          OpaqueRefresh
		expStr     string
		absExpStr  string
		lastUsed   string
		revokedStr sql.NullString
	)
	err = tx.QueryRow(
		`SELECT token_hash, client_id, tenant_id, route_id, scope, expires_at, absolute_expires_at, last_used_at, revoked_at
		 FROM authz_opaque_refresh WHERE token_hash=?`, tokenHash).
		Scan(&r.TokenHash, &r.ClientID, &r.Tenant, &r.Route, &r.Scope, &expStr, &absExpStr, &lastUsed, &revokedStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: opaque refresh not found", ErrInvalidGrant)
		}
		return nil, fmt.Errorf("authz: extend opaque refresh lookup failed: %w", err)
	}
	if revokedStr.Valid {
		return nil, fmt.Errorf("%w: opaque refresh revoked", ErrInvalidGrant)
	}
	if r.ClientID != clientID || r.Tenant != tenant || r.Route != route {
		return nil, fmt.Errorf("%w: opaque refresh binding mismatch", ErrInvalidGrant)
	}
	if derr := decodeOpaqueRefreshRow(&r, expStr, absExpStr, lastUsed, revokedStr); derr != nil {
		return nil, derr
	}
	// OCL-R8-013, OCL-R14-001: Revalidate live authority and scope inside the
	// SAME SQLite transaction.
	if aerr := validateLiveAuthorityInTx(tx, clientID, tenant, route, r.Scope); aerr != nil {
		return nil, aerr
	}
	if now.After(r.ExpiresAt) || now.After(r.AbsoluteExpiresAt) {
		return nil, fmt.Errorf("%w: opaque refresh expired", ErrInvalidGrant)
	}
	// OCL-R9-012: Require nonempty exact canonical expectedScope for live extension.
	if strings.TrimSpace(expectedScope) == "" || strings.TrimSpace(r.Scope) != strings.TrimSpace(expectedScope) {
		return nil, fmt.Errorf("%w: opaque refresh scope mismatch", ErrInvalidGrant)
	}
	nextExp := now.Add(extendBy)
	if nextExp.After(r.AbsoluteExpiresAt) {
		nextExp = r.AbsoluteExpiresAt
	}
	nowStr := now.UTC().Format(time.RFC3339Nano)
	res, err := tx.Exec(
		`UPDATE authz_opaque_refresh SET expires_at=?, last_used_at=? WHERE token_hash=? AND revoked_at IS NULL`,
		nextExp.UTC().Format(time.RFC3339Nano), nowStr, tokenHash)
	if err != nil {
		return nil, fmt.Errorf("authz: extend opaque refresh: %w", err)
	}
	n, rerr := res.RowsAffected()
	if rerr != nil {
		return nil, fmt.Errorf("authz: extend opaque refresh rows affected: %w", rerr)
	}
	if n != 1 {
		return nil, fmt.Errorf("%w: opaque refresh revoked concurrently", ErrInvalidGrant)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("authz: commit extend opaque refresh: %w", err)
	}
	r.ExpiresAt = nextExp
	r.LastUsedAt = now
	return &r, nil
}

// RevokeOpaqueRefresh revokes a single opaque refresh token scoped to tenant+route.
func (s *SQLStore) RevokeOpaqueRefresh(tokenHash, tenant, route string, now time.Time) error {
	if _, err := s.db.Exec(
		`UPDATE authz_opaque_refresh SET revoked_at=? WHERE token_hash=? AND tenant_id=? AND route_id=? AND revoked_at IS NULL`,
		now.UTC().Format(time.RFC3339Nano), tokenHash, tenant, route); err != nil {
		return fmt.Errorf("authz: revoke opaque refresh: %w", err)
	}
	return nil
}

// RevokeOpaqueRefreshForClient revokes all opaque refresh tokens for a client.
func (s *SQLStore) RevokeOpaqueRefreshForClient(clientID string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.db.Exec(
		`UPDATE authz_opaque_refresh SET revoked_at=? WHERE client_id=? AND revoked_at IS NULL`,
		now, clientID); err != nil {
		return fmt.Errorf("authz: revoke opaque refresh: %w", err)
	}
	return nil
}

// RevokeToken durably revokes a token by jti.
func (s *SQLStore) RevokeToken(jti, clientID, tenant, route string) error {
	if jti == "" {
		return fmt.Errorf("authz: token jti is required")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.db.Exec(
		`INSERT INTO authz_revocations(jti, client_id, tenant_id, route_id, revoked_at)
		 VALUES(?,?,?,?,?) ON CONFLICT(jti) DO NOTHING`,
		jti, clientID, tenant, route, now); err != nil {
		return fmt.Errorf("authz: revoke token: %w", err)
	}
	return nil
}

// BurnToken atomically revokes a token by jti and reports whether THIS
// call performed the burn.
func (s *SQLStore) BurnToken(jti, clientID, tenant, route string) (bool, error) {
	if jti == "" {
		return false, fmt.Errorf("authz: token jti is required")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.Exec(
		`INSERT INTO authz_revocations(jti, client_id, tenant_id, route_id, revoked_at)
		 VALUES(?,?,?,?,?) ON CONFLICT(jti) DO NOTHING`,
		jti, clientID, tenant, route, now)
	if err != nil {
		return false, fmt.Errorf("authz: burn token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("authz: burn token: %w", err)
	}
	return n == 1, nil
}

// BurnRefreshTokenAuthorized atomically revalidates live client/grant/policy
// and scope authority AND burns the presented public refresh token jti inside
// ONE SQLite transaction (OCL-R9-011, OCL-R14-001).
func (s *SQLStore) BurnRefreshTokenAuthorized(jti, clientID, tenant, route, requestedScope string) (bool, error) {
	if jti == "" {
		return false, fmt.Errorf("%w: token jti is required", ErrInvalidGrant)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, fmt.Errorf("authz: burn refresh tx: %w", err)
	}
	defer tx.Rollback()
	if aerr := validateLiveAuthorityInTx(tx, clientID, tenant, route, requestedScope); aerr != nil {
		return false, aerr
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := tx.Exec(
		`INSERT INTO authz_revocations(jti, client_id, tenant_id, route_id, revoked_at)
		 VALUES(?,?,?,?,?) ON CONFLICT(jti) DO NOTHING`,
		jti, clientID, tenant, route, now)
	if err != nil {
		return false, fmt.Errorf("authz: burn refresh token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("authz: burn refresh token rows: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("authz: burn refresh token commit: %w", err)
	}
	return n == 1, nil
}

// IsTokenRevoked reports whether a jti is revoked for this tenant+route.
func (s *SQLStore) IsTokenRevoked(jti, tenant, route string) (bool, error) {
	var n int
	if err := s.db.QueryRow(
		`SELECT COUNT(1) FROM authz_revocations WHERE jti=? AND tenant_id=? AND route_id=?`,
		jti, tenant, route).Scan(&n); err != nil {
		return false, fmt.Errorf("authz: token revocation check: %w", err)
	}
	return n > 0, nil
}

// CreateCode inserts a single-use authorization code.
func (s *SQLStore) CreateCode(c Code) error {
	if c.Code == "" {
		return fmt.Errorf("authz: code is required")
	}
	scope := c.Scope
	if scope == "" {
		scope = "mcp:tools offline_access"
	}
	_, err := s.db.Exec(
		`INSERT INTO authz_codes(code, client_id, tenant_id, route_id, redirect_uri, challenge, challenge_method, scope, expires_at)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		c.Code, c.ClientID, c.Tenant, c.Route, c.RedirectURI, c.Challenge, c.ChallengeMethod, scope,
		c.ExpiresAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("authz: create code: %w", err)
	}
	return nil
}

// PeekCode reads and validates an unconsumed, unexpired code bound to
// (client, tenant, route) without mutating state.
func (s *SQLStore) PeekCode(code, expectedClient, expectedTenant, expectedRoute string) (*Code, error) {
	var (
		c         Code
		expiresAt string
		consumed  sql.NullString
	)
	err := s.db.QueryRow(
		`SELECT code, client_id, tenant_id, route_id, redirect_uri, challenge, challenge_method, scope, expires_at, consumed_at
		 FROM authz_codes WHERE code=?`, code).
		Scan(&c.Code, &c.ClientID, &c.Tenant, &c.Route, &c.RedirectURI, &c.Challenge, &c.ChallengeMethod, &c.Scope, &expiresAt, &consumed)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: unknown authorization code", ErrInvalidGrant)
		}
		return nil, fmt.Errorf("authz: peek code lookup failed: %w", err)
	}
	if c.ClientID != expectedClient || c.Tenant != expectedTenant || c.Route != expectedRoute {
		return nil, fmt.Errorf("%w: authorization code is not bound to this client and route", ErrInvalidGrant)
	}
	if derr := decodeAuthCodeRow(&c, expiresAt, consumed); derr != nil {
		return nil, derr
	}
	if c.ConsumedAt != nil {
		return nil, fmt.Errorf("%w: authorization code already used", ErrInvalidGrant)
	}
	if c.Expired() {
		return nil, fmt.Errorf("%w: authorization code expired", ErrInvalidGrant)
	}
	return &c, nil
}

// InvalidateCode marks an authorization code consumed without issuing
// credentials (fail-closed PKCE anti-brute-force invalidation, OCL-R6-007).
func (s *SQLStore) InvalidateCode(code, expectedClient, expectedTenant, expectedRoute string) error {
	_, err := s.db.Exec(
		`UPDATE authz_codes SET consumed_at=? WHERE code=? AND client_id=? AND tenant_id=? AND route_id=? AND consumed_at IS NULL`,
		time.Now().UTC().Format(time.RFC3339Nano), code, expectedClient, expectedTenant, expectedRoute,
	)
	return err
}

// ConsumeCode atomically marks a code consumed and returns it, scoped to
// the expected client + tenant + route.
func (s *SQLStore) ConsumeCode(code, expectedClient, expectedTenant, expectedRoute string) (*Code, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("authz: consume code: %w", err)
	}
	defer tx.Rollback()
	var (
		c         Code
		expiresAt string
		consumed  sql.NullString
	)
	err = tx.QueryRow(
		`SELECT code, client_id, tenant_id, route_id, redirect_uri, challenge, challenge_method, scope, expires_at, consumed_at
		 FROM authz_codes WHERE code=?`, code).
		Scan(&c.Code, &c.ClientID, &c.Tenant, &c.Route, &c.RedirectURI, &c.Challenge, &c.ChallengeMethod, &c.Scope, &expiresAt, &consumed)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: unknown authorization code", ErrInvalidGrant)
		}
		return nil, fmt.Errorf("authz: consume code lookup failed: %w", err)
	}
	if c.ClientID != expectedClient || c.Tenant != expectedTenant || c.Route != expectedRoute {
		return nil, fmt.Errorf("%w: authorization code is not bound to this client and route", ErrInvalidGrant)
	}
	if derr := decodeAuthCodeRow(&c, expiresAt, consumed); derr != nil {
		return nil, derr
	}
	if c.ConsumedAt != nil {
		return nil, fmt.Errorf("%w: authorization code already used", ErrInvalidGrant)
	}
	if time.Now().After(c.ExpiresAt) {
		return nil, fmt.Errorf("%w: authorization code expired", ErrInvalidGrant)
	}
	nowUTC := time.Now().UTC()
	res, err := tx.Exec(`UPDATE authz_codes SET consumed_at=? WHERE code=? AND consumed_at IS NULL`, nowUTC.Format(time.RFC3339Nano), code)
	if err != nil {
		return nil, fmt.Errorf("authz: consume code: %w", err)
	}
	n, rerr := res.RowsAffected()
	if rerr != nil {
		return nil, fmt.Errorf("authz: consume code rows affected: %w", rerr)
	}
	if n != 1 {
		return nil, fmt.Errorf("%w: authorization code already used", ErrInvalidGrant)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("authz: consume code commit: %w", err)
	}
	now := time.Now()
	c.ConsumedAt = &now
	return &c, nil
}

// ConsumeCodeWithOpaqueRefresh is the authoritative issuance transaction:
// inside ONE SQLite transaction it revalidates that the client is unrevoked and
// its grant is still active, consumes the authorization code, and persists any
// prepared opaque refresh record (OCL-R4-005, OCL-R6-007, OCL-R10-011).
func (s *SQLStore) ConsumeCodeWithOpaqueRefresh(code, expectedClient, expectedTenant, expectedRoute string, refresh *OpaqueRefresh) (*Code, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("authz: consume code: %w", err)
	}
	defer tx.Rollback()

	var (
		c         Code
		expiresAt string
		consumed  sql.NullString
	)
	err = tx.QueryRow(
		`SELECT code, client_id, tenant_id, route_id, redirect_uri, challenge, challenge_method, scope, expires_at, consumed_at
		 FROM authz_codes WHERE code=?`, code).
		Scan(&c.Code, &c.ClientID, &c.Tenant, &c.Route, &c.RedirectURI, &c.Challenge, &c.ChallengeMethod, &c.Scope, &expiresAt, &consumed)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: unknown authorization code", ErrInvalidGrant)
		}
		return nil, fmt.Errorf("authz: consume code lookup failed: %w", err)
	}
	if c.ClientID != expectedClient || c.Tenant != expectedTenant || c.Route != expectedRoute {
		return nil, fmt.Errorf("%w: authorization code is not bound to this client and route", ErrInvalidGrant)
	}
	if derr := decodeAuthCodeRow(&c, expiresAt, consumed); derr != nil {
		return nil, derr
	}
	if c.ConsumedAt != nil {
		return nil, fmt.Errorf("%w: authorization code already used", ErrInvalidGrant)
	}
	if time.Now().After(c.ExpiresAt) {
		return nil, fmt.Errorf("%w: authorization code expired", ErrInvalidGrant)
	}
	// OCL-R8-012, OCL-R14-001: Delegate transactional live-authority and scope
	// evaluation to the single shared validateLiveAuthorityInTx helper.
	if aerr := validateLiveAuthorityInTx(tx, c.ClientID, c.Tenant, c.Route, c.Scope); aerr != nil {
		return nil, aerr
	}
	nowUTC := time.Now().UTC()
	if refresh != nil {
		if refresh.TokenHash == "" {
			return nil, fmt.Errorf("authz: opaque refresh token hash required")
		}
		if refresh.ClientID != c.ClientID || refresh.Tenant != c.Tenant || refresh.Route != c.Route {
			return nil, fmt.Errorf("authz: opaque refresh binding mismatch")
		}
		if strings.TrimSpace(refresh.Scope) == "" || strings.TrimSpace(refresh.Scope) != strings.TrimSpace(c.Scope) {
			return nil, fmt.Errorf("authz: opaque refresh scope mismatch")
		}
		if refresh.ExpiresAt.IsZero() || refresh.AbsoluteExpiresAt.IsZero() || !refresh.ExpiresAt.After(nowUTC) || refresh.ExpiresAt.After(refresh.AbsoluteExpiresAt) {
			return nil, fmt.Errorf("authz: opaque refresh expiry invalid")
		}
	}
	res, err := tx.Exec(`UPDATE authz_codes SET consumed_at=? WHERE code=? AND consumed_at IS NULL`, nowUTC.Format(time.RFC3339Nano), code)
	if err != nil {
		return nil, fmt.Errorf("authz: consume code: %w", err)
	}
	n, rerr := res.RowsAffected()
	if rerr != nil {
		return nil, fmt.Errorf("authz: consume code rows affected: %w", rerr)
	}
	if n != 1 {
		return nil, fmt.Errorf("%w: authorization code already used", ErrInvalidGrant)
	}
	if refresh != nil {
		if _, err := tx.Exec(
			`INSERT INTO authz_opaque_refresh(token_hash, family_id, client_id, tenant_id, route_id, scope, expires_at, absolute_expires_at, last_used_at)
			 VALUES(?,?,?,?,?,?,?,?,?)`,
			refresh.TokenHash, refresh.FamilyID, refresh.ClientID, refresh.Tenant, refresh.Route, refresh.Scope,
			refresh.ExpiresAt.UTC().Format(time.RFC3339Nano),
			refresh.AbsoluteExpiresAt.UTC().Format(time.RFC3339Nano),
			refresh.LastUsedAt.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return nil, fmt.Errorf("authz: create opaque refresh: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("authz: consume code commit: %w", err)
	}
	now := time.Now()
	c.ConsumedAt = &now
	return &c, nil
}
