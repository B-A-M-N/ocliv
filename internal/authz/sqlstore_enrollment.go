package authz

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

func scanEnrollmentRow(scan func(dest ...any) error) (*Enrollment, error) {
	var e Enrollment
	var scopesRaw, createdStr, expiresStr string
	var claimedStr, redeemedStr, revokedStr sql.NullString
	if err := scan(
		&e.ID, &e.CapHash, &e.TenantID, &e.RouteID, &e.OwnerKeyID,
		&e.Label, &scopesRaw, &e.State, &e.ClaimedClientID,
		&createdStr, &expiresStr, &claimedStr, &redeemedStr, &revokedStr,
	); err != nil {
		return nil, err
	}
	e.AllowedScopes = ParseScopeString(scopesRaw)
	if t, err := time.Parse(time.RFC3339Nano, createdStr); err == nil {
		e.CreatedAt = t
	}
	if t, err := time.Parse(time.RFC3339Nano, expiresStr); err == nil {
		e.ExpiresAt = t
	}
	if claimedStr.Valid && claimedStr.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, claimedStr.String); err == nil {
			e.ClaimedAt = &t
		}
	}
	if redeemedStr.Valid && redeemedStr.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, redeemedStr.String); err == nil {
			e.RedeemedAt = &t
		}
	}
	if revokedStr.Valid && revokedStr.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, revokedStr.String); err == nil {
			e.RevokedAt = &t
		}
	}
	return &e, nil
}

// verifyEnrollmentOwnerInTx enforces that an enrollment has an explicit,
// active, non-revoked issuing publisher key that still owns the publication
// (OCL-ENR-005). Unlike internal helper calls, empty OwnerKeyID fails closed.
func verifyEnrollmentOwnerInTx(tx *sql.Tx, tenant, route, ownerKeyID string) error {
	if strings.TrimSpace(ownerKeyID) == "" {
		return fmt.Errorf("%w: enrollment issuing owner key is required", ErrAuthorityRevoked)
	}
	return verifyPublicationAuthorityInTx(tx, PublicationMutationAuthority{
		TenantID:   tenant,
		RouteID:    route,
		OwnerKeyID: ownerKeyID,
	})
}

// insertClientWithQuotaInTx enforces the canonical MaxClientsPerRoute bound
// (evicting the oldest unapproved non-revoked registration when needed) inside
// an existing transaction (OCL-ENR-008).
func insertClientWithQuotaInTx(tx *sql.Tx, c Client, now time.Time) error {
	if c.ID == "" {
		return fmt.Errorf("%w: client id is required", ErrInvalidInput)
	}
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return fmt.Errorf("authz: marshal redirect_uris: %w", err)
	}
	var n int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_clients WHERE tenant_id=? AND route_id=?`,
		c.Tenant, c.Route,
	).Scan(&n); err != nil {
		return fmt.Errorf("%w: count clients: %v", ErrStoreFault, err)
	}
	if n >= MaxClientsPerRoute {
		var victimID string
		err := tx.QueryRow(
			`SELECT c.id FROM authz_clients c
			 WHERE c.tenant_id=? AND c.route_id=? AND c.revoked_at IS NULL
			   AND NOT EXISTS (
			     SELECT 1 FROM authz_grants g
			     WHERE g.client_id=c.id AND g.tenant_id=c.tenant_id AND g.route_id=c.route_id
			       AND g.status IN ('active', 'revoked')
			   )
			 ORDER BY c.created_at ASC, c.id ASC LIMIT 1`,
			c.Tenant, c.Route,
		).Scan(&victimID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrClientQuota
		}
		if err != nil {
			return fmt.Errorf("%w: select oldest unused client: %v", ErrStoreFault, err)
		}
		if _, err := tx.Exec(`DELETE FROM authz_enrollment_candidates WHERE client_id=?`, victimID); err != nil {
			return fmt.Errorf("%w: delete evicted candidate link: %v", ErrStoreFault, err)
		}
		if _, err := tx.Exec(
			`DELETE FROM authz_grants WHERE client_id=? AND tenant_id=? AND route_id=? AND status='pending'`,
			victimID, c.Tenant, c.Route,
		); err != nil {
			return fmt.Errorf("%w: delete pending grant for evicted client: %v", ErrStoreFault, err)
		}
		res, err := tx.Exec(
			`DELETE FROM authz_clients
			 WHERE id=? AND tenant_id=? AND route_id=? AND revoked_at IS NULL
			   AND NOT EXISTS (
			     SELECT 1 FROM authz_grants g
			     WHERE g.client_id=authz_clients.id
			       AND g.tenant_id=authz_clients.tenant_id
			       AND g.route_id=authz_clients.route_id
			       AND g.status IN ('active', 'revoked')
			   )`,
			victimID, c.Tenant, c.Route,
		)
		if err != nil {
			return fmt.Errorf("%w: evict oldest unused client: %v", ErrStoreFault, err)
		}
		if deleted, _ := res.RowsAffected(); deleted != 1 {
			return ErrClientQuota
		}
	}
	createdAt := c.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_clients(id, name, redirect_uris, created_at, tenant_id, route_id, client_secret_hash, client_mode, refresh_policy)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		c.ID, c.Name, string(uris), createdAt.UTC().Format(time.RFC3339Nano), c.Tenant, c.Route,
		c.ClientSecretHash, defaultClientMode(c.ClientMode), c.RefreshPolicy,
	); err != nil {
		return fmt.Errorf("%w: insert client: %v", ErrStoreFault, err)
	}
	return nil
}

// EnrollmentScopeCeiling validates replacement or initial-issuance scopes
// against the CURRENT publication policy inside the open transaction (OCL-R28-011):
// a policy reduction made after the original issuance applies to replacements too.
func enrollmentScopeCeilingInTx(tx *sql.Tx, tenant, route string, canonicalScopes []string) error {
	pubPol, err := loadPublicationPolicyInTx(tx, tenant, route)
	if err != nil {
		return err
	}
	if ok, bad := ScopeSubset(canonicalScopes, pubPol.EffectiveAllowedScopes()); !ok {
		return fmt.Errorf("%w: replacement scope %q exceeds publication authority policy", ErrInvalidInput, bad)
	}
	return nil
}

// enrollmentFederatedProhibitionInTx rejects capability enrollment when an
// active federated visitor policy covers (tenant, route), inside the open
// transaction (OCL-R28-011). Both initial issuance and replacement share it.
func enrollmentFederatedProhibitionInTx(tx *sql.Tx, tenant, route string) error {
	var fedCount int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_visitor_policies
		 WHERE tenant_id=? AND route_id=? AND mode='federated' AND enabled=1 AND revoked_at IS NULL`,
		tenant, route,
	).Scan(&fedCount); err != nil {
		return fmt.Errorf("%w: check visitor auth policy: %v", ErrStoreFault, err)
	}
	if fedCount > 0 {
		return fmt.Errorf("%w: capability enrollment is prohibited on federated route", ErrFederatedPolicyRequired)
	}
	return nil
}

// enrollmentOpenQuotaInTx enforces MaxOpenEnrollmentsPerRoute on (tenant,
// route), excluding the given enrollment IDs (a replacement excludes the
// previous enrollment it revokes in the same transaction).
func enrollmentOpenQuotaInTx(tx *sql.Tx, tenant, route, nowStr string, excludeIDs ...string) error {
	args := []any{tenant, route, EnrollmentStateOpen, nowStr}
	query := `SELECT COUNT(1) FROM authz_enrollments
		 WHERE tenant_id=? AND route_id=? AND state=? AND revoked_at IS NULL
		   AND expires_at > ?`
	for _, id := range excludeIDs {
		query += ` AND id <> ?`
		args = append(args, id)
	}
	var openCount int
	if err := tx.QueryRow(query, args...).Scan(&openCount); err != nil {
		return fmt.Errorf("%w: count open enrollments: %v", ErrStoreFault, err)
	}
	if openCount >= MaxOpenEnrollmentsPerRoute {
		return ErrEnrollmentQuota
	}
	return nil
}

// revokeEnrollmentBoundCredentialsInTx revokes every provisional candidate and
// the claimed client bound to one enrollment: authz_codes, grants, clients.
// Every statement's error is checked (OCL-R28-011): a failed revocation aborts
// the surrounding transaction so credential state never diverges from the
// enrollment row.
func revokeEnrollmentBoundCredentialsInTx(tx *sql.Tx, tenant, route string, enrollmentID, claimedClientID, nowStr string) error {
	candRows, err := tx.Query(`SELECT client_id FROM authz_enrollment_candidates WHERE enrollment_id=?`, enrollmentID)
	if err != nil {
		return fmt.Errorf("%w: list enrollment candidates for revocation: %v", ErrStoreFault, err)
	}
	var cands []string
	for candRows.Next() {
		var cid string
		if err := candRows.Scan(&cid); err != nil {
			candRows.Close()
			return fmt.Errorf("%w: scan enrollment candidate: %v", ErrStoreFault, err)
		}
		cands = append(cands, cid)
	}
	if err := candRows.Err(); err != nil {
		candRows.Close()
		return fmt.Errorf("%w: iterate enrollment candidates: %v", ErrStoreFault, err)
	}
	candRows.Close()
	if claimedClientID != "" {
		cands = append(cands, claimedClientID)
	}
	for _, cid := range cands {
		if _, err := tx.Exec(`UPDATE authz_codes SET consumed_at=? WHERE client_id=? AND tenant_id=? AND route_id=? AND consumed_at IS NULL`, nowStr, cid, tenant, route); err != nil {
			return fmt.Errorf("%w: consume enrollment codes for %s: %v", ErrStoreFault, cid, err)
		}
		if _, err := tx.Exec(`UPDATE authz_grants SET status=?, updated_at=?, skip_pairing=0 WHERE client_id=? AND tenant_id=? AND route_id=?`, string(GrantRevoked), nowStr, cid, tenant, route); err != nil {
			return fmt.Errorf("%w: revoke enrollment grant for %s: %v", ErrStoreFault, cid, err)
		}
		if _, err := tx.Exec(`UPDATE authz_clients SET revoked_at=COALESCE(revoked_at, ?) WHERE id=? AND tenant_id=?`, nowStr, cid, tenant); err != nil {
			return fmt.Errorf("%w: revoke enrollment client %s: %v", ErrStoreFault, cid, err)
		}
	}
	if _, err := tx.Exec(`DELETE FROM authz_enrollment_candidates WHERE enrollment_id=?`, enrollmentID); err != nil {
		return fmt.Errorf("%w: clear enrollment candidates: %v", ErrStoreFault, err)
	}
	return nil
}

// CreateEnrollmentAuthorized verifies explicit publisher key ownership,
// non-federated policy, open-enrollment quota, and scope ceiling inside ONE
// transaction before persisting a new short-lived enrollment capability hash.
func (s *SQLStore) CreateEnrollmentAuthorized(auth PublicationMutationAuthority, e Enrollment) error {
	if e.ID == "" || e.CapHash == "" {
		return fmt.Errorf("%w: enrollment id and cap_hash required", ErrInvalidInput)
	}
	if strings.TrimSpace(auth.OwnerKeyID) == "" {
		return fmt.Errorf("%w: issuing owner key required for enrollment", ErrAuthorityRevoked)
	}
	if e.ExpiresAt.IsZero() || !e.ExpiresAt.After(e.CreatedAt) {
		return fmt.Errorf("%w: enrollment expiry must be after creation", ErrInvalidInput)
	}
	canonicalScopes := NormalizeScopeList(e.AllowedScopes)
	if len(canonicalScopes) == 0 {
		return fmt.Errorf("%w: invalid enrollment scopes", ErrInvalidInput)
	}
	if err := validateEnrollmentLifetime(e.CreatedAt, e.ExpiresAt); err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("%w: begin create enrollment tx: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()

	if err := verifyEnrollmentOwnerInTx(tx, auth.TenantID, auth.RouteID, auth.OwnerKeyID); err != nil {
		return err
	}
	if err := enrollmentFederatedProhibitionInTx(tx, auth.TenantID, auth.RouteID); err != nil {
		return err
	}
	now := e.CreatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if err := enrollmentOpenQuotaInTx(tx, auth.TenantID, auth.RouteID, now.Format(time.RFC3339Nano)); err != nil {
		return err
	}
	if err := enrollmentScopeCeilingInTx(tx, auth.TenantID, auth.RouteID, canonicalScopes); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_enrollments(
			id, cap_hash, tenant_id, route_id, owner_key_id, label,
			allowed_scopes, state, claimed_client_id, created_at, expires_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.CapHash, auth.TenantID, auth.RouteID, auth.OwnerKeyID, strings.TrimSpace(e.Label),
		strings.Join(canonicalScopes, " "), EnrollmentStateOpen, "",
		now.Format(time.RFC3339Nano), e.ExpiresAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return fmt.Errorf("%w: insert enrollment: %v", ErrStoreFault, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: commit create enrollment: %v", ErrStoreFault, err)
	}
	return nil
}

// EnrollmentReplacementResult describes the committed reauthorization outcome
// (OCL-CLOSE-002): the previous enrollment and any credentials bound to it
// were revoked, and the replacement enrollment was inserted, in ONE
// transaction. The relay invalidates live streams only after Commit
// succeeded.
type EnrollmentReplacementResult struct {
	PreviousEnrollmentID string
	ReplacementID        string
	ClientID             string // claimed client of the previous enrollment ("" if unredeemed)
	TenantID             string
	RouteID              string
	RevokedOpaqueRefresh int
	RevokedGrant         bool
	RevokedClient        bool
}

// ReauthorizeEnrollmentAuthorized performs owner-authenticated enrollment
// replacement atomically (OCL-CLOSE-002). Within one transaction it:
//   - verifies the requesting owner's live publication authority,
//   - validates the existing enrollment (not found / already replaced),
//   - validates replacement scopes against the CURRENT publication policy,
//   - validates the open-enrollment quota,
//   - revokes the previous enrollment, its provisional candidates, and any
//     bound client credentials,
//   - inserts the replacement enrollment, and commits.
//
// If the replacement insert fails (storage error, policy change, quota), the
// transaction rolls back and the previous enrollment stays fully valid —
// the old connection is never destroyed by a failed recovery attempt.
// Only after Commit does the caller invalidate active streams.
func (s *SQLStore) ReauthorizeEnrollmentAuthorized(
	auth PublicationMutationAuthority,
	previousID string,
	replacement Enrollment,
	now time.Time,
) (*EnrollmentReplacementResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	nowStr := now.Format(time.RFC3339Nano)
	if replacement.ID == "" || replacement.CapHash == "" {
		return nil, fmt.Errorf("%w: replacement enrollment id and cap_hash required", ErrInvalidInput)
	}
	canonicalScopes := NormalizeScopeList(replacement.AllowedScopes)
	if len(canonicalScopes) == 0 {
		return nil, fmt.Errorf("%w: invalid replacement enrollment scopes", ErrInvalidInput)
	}
	if replacement.ExpiresAt.IsZero() || !replacement.ExpiresAt.After(now) {
		return nil, fmt.Errorf("%w: replacement enrollment expiry must be in the future", ErrInvalidInput)
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("%w: begin reauthorize enrollment tx: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()

	if err := verifyEnrollmentOwnerInTx(tx, auth.TenantID, auth.RouteID, auth.OwnerKeyID); err != nil {
		return nil, err
	}
	var claimedClientID string
	var prevState string
	err = tx.QueryRow(
		`SELECT claimed_client_id, state FROM authz_enrollments WHERE id=? AND tenant_id=? AND route_id=?`,
		previousID, auth.TenantID, auth.RouteID,
	).Scan(&claimedClientID, &prevState)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnrollmentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("%w: lookup enrollment for reauthorize: %v", ErrStoreFault, err)
	}
	if prevState == EnrollmentStateRevoked {
		return nil, fmt.Errorf("%w: previous enrollment already revoked", ErrEnrollmentRevoked)
	}
	// Shared creation invariants (OCL-R28-011): replacement enforces the same
	// lifetime bounds, federated prohibition, scope ceiling, and open quota as
	// initial issuance — via the same transaction-aware helpers.
	if err := validateEnrollmentLifetime(now, replacement.ExpiresAt); err != nil {
		return nil, err
	}
	if err := enrollmentFederatedProhibitionInTx(tx, auth.TenantID, auth.RouteID); err != nil {
		return nil, err
	}

	// Scope ceiling against the CURRENT policy: a policy reduction made
	// after the original issuance applies to replacements too.
	if err := enrollmentScopeCeilingInTx(tx, auth.TenantID, auth.RouteID, canonicalScopes); err != nil {
		return nil, err
	}

	// Quota: the replacement occupies an open slot; the previous enrollment
	// is being revoked in this same transaction, so it is excluded.
	if err := enrollmentOpenQuotaInTx(tx, auth.TenantID, auth.RouteID, nowStr, previousID); err != nil {
		return nil, err
	}

	// Claim exactly this predecessor before inserting its successor. Both
	// changes remain in the same transaction, so an insertion failure rolls
	// the claim back along with every revocation.
	result, err := tx.Exec(
		`UPDATE authz_enrollments SET state=?, revoked_at=?
		 WHERE id=? AND tenant_id=? AND route_id=? AND state IN (?, ?) AND revoked_at IS NULL`,
		EnrollmentStateRevoked, nowStr, previousID, auth.TenantID, auth.RouteID, EnrollmentStateOpen, EnrollmentStateRedeemed,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: revoke previous enrollment: %v", ErrStoreFault, err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("%w: count revoked predecessors: %v", ErrStoreFault, err)
	}
	if n != 1 {
		return nil, ErrEnrollmentConsumed
	}
	if err := revokeEnrollmentBoundCredentialsInTx(tx, auth.TenantID, auth.RouteID, previousID, claimedClientID, nowStr); err != nil {
		return nil, err
	}

	out := &EnrollmentReplacementResult{
		PreviousEnrollmentID: previousID,
		ReplacementID:        replacement.ID,
		ClientID:             claimedClientID,
		TenantID:             auth.TenantID,
		RouteID:              auth.RouteID,
	}
	if claimedClientID != "" {
		rRef, err := tx.Exec(
			`UPDATE authz_opaque_refresh SET revoked_at=? WHERE client_id=? AND tenant_id=? AND route_id=? AND revoked_at IS NULL`,
			nowStr, claimedClientID, auth.TenantID, auth.RouteID,
		)
		if err != nil {
			return nil, fmt.Errorf("%w: revoke enrollment refresh: %v", ErrStoreFault, err)
		}
		if n, _ := rRef.RowsAffected(); n > 0 {
			out.RevokedOpaqueRefresh = int(n)
		}
		rGrant, err := tx.Exec(
			`UPDATE authz_grants SET status=?, updated_at=?, skip_pairing=0 WHERE client_id=? AND tenant_id=? AND route_id=?`,
			string(GrantRevoked), nowStr, claimedClientID, auth.TenantID, auth.RouteID,
		)
		if err != nil {
			return nil, fmt.Errorf("%w: revoke enrollment grant: %v", ErrStoreFault, err)
		}
		if n, _ := rGrant.RowsAffected(); n > 0 {
			out.RevokedGrant = true
		}
		rClient, err := tx.Exec(
			`UPDATE authz_clients SET revoked_at=COALESCE(revoked_at, ?) WHERE id=? AND tenant_id=?`,
			nowStr, claimedClientID, auth.TenantID,
		)
		if err != nil {
			return nil, fmt.Errorf("%w: revoke enrollment client: %v", ErrStoreFault, err)
		}
		if n, _ := rClient.RowsAffected(); n > 0 {
			out.RevokedClient = true
		}
	}

	// Insert the replacement. Any failure here rolls back the revocation
	// above: the previous connection survives a failed recovery (the
	// OCL-CLOSE-002 acceptance case).
	if _, err := tx.Exec(
		`INSERT INTO authz_enrollments(
			id, cap_hash, tenant_id, route_id, owner_key_id, label,
			allowed_scopes, state, claimed_client_id, created_at, expires_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		replacement.ID, replacement.CapHash, auth.TenantID, auth.RouteID, auth.OwnerKeyID, strings.TrimSpace(replacement.Label),
		strings.Join(canonicalScopes, " "), EnrollmentStateOpen, "",
		nowStr, replacement.ExpiresAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return nil, fmt.Errorf("%w: insert replacement enrollment: %v", ErrStoreFault, err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("%w: commit reauthorize enrollment: %v", ErrStoreFault, err)
	}
	return out, nil
}

func (s *SQLStore) GetEnrollmentByCapHash(capHash, tenant, route string) (*Enrollment, error) {
	row := s.db.QueryRow(
		`SELECT id, cap_hash, tenant_id, route_id, owner_key_id, label, allowed_scopes,
		        state, claimed_client_id, created_at, expires_at, claimed_at, redeemed_at, revoked_at
		 FROM authz_enrollments
		 WHERE cap_hash=? AND tenant_id=? AND route_id=?`,
		capHash, tenant, route,
	)
	e, err := scanEnrollmentRow(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnrollmentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("%w: lookup enrollment: %v", ErrStoreFault, err)
	}
	return e, nil
}

func (s *SQLStore) GetEnrollmentByID(id, tenant, route string) (*Enrollment, error) {
	row := s.db.QueryRow(
		`SELECT id, cap_hash, tenant_id, route_id, owner_key_id, label, allowed_scopes,
		        state, claimed_client_id, created_at, expires_at, claimed_at, redeemed_at, revoked_at
		 FROM authz_enrollments
		 WHERE id=? AND tenant_id=? AND route_id=?`,
		id, tenant, route,
	)
	e, err := scanEnrollmentRow(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnrollmentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("%w: lookup enrollment by id: %v", ErrStoreFault, err)
	}
	return e, nil
}

func (s *SQLStore) ListEnrollments(tenant, route string) ([]Enrollment, error) {
	rows, err := s.db.Query(
		`SELECT id, cap_hash, tenant_id, route_id, owner_key_id, label, allowed_scopes,
		        state, claimed_client_id, created_at, expires_at, claimed_at, redeemed_at, revoked_at
		 FROM authz_enrollments
		 WHERE tenant_id=? AND route_id=?
		 ORDER BY created_at DESC`,
		tenant, route,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: list enrollments: %v", ErrStoreFault, err)
	}
	defer rows.Close()
	var out []Enrollment
	for rows.Next() {
		e, err := scanEnrollmentRow(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("%w: scan enrollment: %v", ErrStoreFault, err)
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// RegisterEnrollmentCandidate registers a provisional client against an open,
// unexpired, unrevoked enrollment without spending enrollment authority yet
// (OCL-ENR-002). Revalidates issuing publisher authority (OCL-ENR-005) and
// enforces both per-enrollment and canonical route client quotas (OCL-ENR-008).
func (s *SQLStore) RegisterEnrollmentCandidate(capHash, tenant, route string, c Client, now time.Time) (*Enrollment, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := now.UTC()
	nowStr := nowUTC.Format(time.RFC3339Nano)
	if c.Tenant != tenant || c.Route != route {
		return nil, fmt.Errorf("%w: client tenant/route mismatch", ErrInvalidInput)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("%w: begin candidate register tx: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()

	row := tx.QueryRow(
		`SELECT id, cap_hash, tenant_id, route_id, owner_key_id, label, allowed_scopes,
		        state, claimed_client_id, created_at, expires_at, claimed_at, redeemed_at, revoked_at
		 FROM authz_enrollments
		 WHERE cap_hash=? AND tenant_id=? AND route_id=?`,
		capHash, tenant, route,
	)
	enr, err := scanEnrollmentRow(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnrollmentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("%w: lookup enrollment in candidate tx: %v", ErrStoreFault, err)
	}
	if enr.RevokedAt != nil || enr.State == EnrollmentStateRevoked {
		return nil, ErrEnrollmentRevoked
	}
	if enr.State != EnrollmentStateOpen {
		return nil, ErrEnrollmentConsumed
	}
	if !nowUTC.Before(enr.ExpiresAt) {
		return nil, ErrEnrollmentExpired
	}
	if err := verifyEnrollmentOwnerInTx(tx, tenant, route, enr.OwnerKeyID); err != nil {
		return nil, err
	}
	var fedCount int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_visitor_policies
		 WHERE tenant_id=? AND route_id=? AND mode='federated' AND enabled=1 AND revoked_at IS NULL`,
		tenant, route,
	).Scan(&fedCount); err != nil {
		return nil, fmt.Errorf("%w: check visitor policy: %v", ErrStoreFault, err)
	}
	if fedCount > 0 {
		return nil, fmt.Errorf("%w: capability enrollment is prohibited on federated route", ErrFederatedPolicyRequired)
	}
	var candCount int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_enrollment_candidates WHERE enrollment_id=?`,
		enr.ID,
	).Scan(&candCount); err != nil {
		return nil, fmt.Errorf("%w: count enrollment candidates: %v", ErrStoreFault, err)
	}
	if candCount >= MaxProvisionalClientsPerEnrollment {
		return nil, ErrEnrollmentQuota
	}
	if err := insertClientWithQuotaInTx(tx, c, nowUTC); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_grants(client_id, tenant_id, route_id, status, created_at, updated_at, allowed_scopes)
		 VALUES(?,?,?,?,?,?,?)`,
		c.ID, tenant, route, string(GrantPending), nowStr, nowStr, strings.Join(enr.AllowedScopes, " "),
	); err != nil {
		return nil, fmt.Errorf("%w: insert candidate pending grant: %v", ErrStoreFault, err)
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_enrollment_candidates(enrollment_id, client_id, tenant_id, route_id, created_at)
		 VALUES(?,?,?,?,?)`,
		enr.ID, c.ID, tenant, route, nowStr,
	); err != nil {
		return nil, fmt.Errorf("%w: insert enrollment candidate: %v", ErrStoreFault, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("%w: commit candidate register: %v", ErrStoreFault, err)
	}
	return enr, nil
}

// PrepareEnrollmentAuthCode validates an open enrollment, issuing publisher
// authority, candidate membership, and scope ceiling, and persists a
// single-use PKCE-bound authorization code without consuming enrollment
// authority yet (OCL-ENR-002).
func (s *SQLStore) PrepareEnrollmentAuthCode(capHash, clientID, tenant, route string, code Code, now time.Time) (*Enrollment, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := now.UTC()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("%w: begin prepare enrollment code tx: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()

	row := tx.QueryRow(
		`SELECT id, cap_hash, tenant_id, route_id, owner_key_id, label, allowed_scopes,
		        state, claimed_client_id, created_at, expires_at, claimed_at, redeemed_at, revoked_at
		 FROM authz_enrollments
		 WHERE cap_hash=? AND tenant_id=? AND route_id=?`,
		capHash, tenant, route,
	)
	enr, err := scanEnrollmentRow(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnrollmentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("%w: lookup enrollment in prepare tx: %v", ErrStoreFault, err)
	}
	if enr.RevokedAt != nil || enr.State == EnrollmentStateRevoked {
		return nil, ErrEnrollmentRevoked
	}
	if enr.State != EnrollmentStateOpen {
		return nil, ErrEnrollmentConsumed
	}
	if !nowUTC.Before(enr.ExpiresAt) {
		return nil, ErrEnrollmentExpired
	}
	if err := verifyEnrollmentOwnerInTx(tx, tenant, route, enr.OwnerKeyID); err != nil {
		return nil, err
	}
	var fedCount int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_visitor_policies
		 WHERE tenant_id=? AND route_id=? AND mode='federated' AND enabled=1 AND revoked_at IS NULL`,
		tenant, route,
	).Scan(&fedCount); err != nil {
		return nil, fmt.Errorf("%w: check visitor policy: %v", ErrStoreFault, err)
	}
	if fedCount > 0 {
		return nil, fmt.Errorf("%w: capability enrollment is prohibited on federated route", ErrFederatedPolicyRequired)
	}
	var isCand int
	if err := tx.QueryRow(
		`SELECT 1 FROM authz_enrollment_candidates WHERE enrollment_id=? AND client_id=? AND tenant_id=? AND route_id=?`,
		enr.ID, clientID, tenant, route,
	).Scan(&isCand); err != nil {
		return nil, ErrEnrollmentClientMismatch
	}
	var clientRevoked sql.NullString
	if err := tx.QueryRow(
		`SELECT revoked_at FROM authz_clients WHERE id=? AND tenant_id=? AND route_id=?`,
		clientID, tenant, route,
	).Scan(&clientRevoked); err != nil {
		return nil, ErrEnrollmentClientMismatch
	}
	if clientRevoked.Valid {
		return nil, ErrEnrollmentRevoked
	}
	var grantStatus string
	if err := tx.QueryRow(
		`SELECT status FROM authz_grants WHERE client_id=? AND tenant_id=? AND route_id=?`,
		clientID, tenant, route,
	).Scan(&grantStatus); err != nil || grantStatus != string(GrantPending) {
		return nil, ErrInvalidGrant
	}
	pubPol, err := loadPublicationPolicyInTx(tx, tenant, route)
	if err != nil {
		return nil, err
	}
	reqScopes := ParseScopeString(code.Scope)
	if len(reqScopes) == 0 {
		return nil, fmt.Errorf("%w: empty scope", ErrInvalidGrant)
	}
	if ok, bad := ScopeSubset(reqScopes, enr.AllowedScopes); !ok {
		return nil, fmt.Errorf("%w: scope %q exceeds enrollment authority", ErrInvalidGrant, bad)
	}
	if ok, bad := ScopeSubset(reqScopes, pubPol.EffectiveAllowedScopes()); !ok {
		return nil, fmt.Errorf("%w: scope %q exceeds publication authority", ErrInvalidGrant, bad)
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_codes(code, client_id, tenant_id, route_id, redirect_uri, challenge, challenge_method, scope, expires_at)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		code.Code, code.ClientID, tenant, route, code.RedirectURI,
		code.Challenge, code.ChallengeMethod, code.Scope, code.ExpiresAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return nil, fmt.Errorf("%w: insert prepared enrollment code: %v", ErrStoreFault, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("%w: commit prepare enrollment code: %v", ErrStoreFault, err)
	}
	return enr, nil
}

// SettleEnrollmentCodeWithOpaqueRefresh is the authoritative atomic settlement
// transaction at code exchange (OCL-ENR-002, OCL-ENR-005, OCL-ENR-006):
//  1. Revalidates enrollment open/unexpired/unrevoked, issuing publisher key,
//     non-federated policy, live publication policy, candidate membership, and
//     authorization code validity.
//  2. Atomically consumes the enrollment (open -> redeemed, RowsAffected == 1).
//  3. Atomically activates the winning grant (pending -> active, skip_pairing=0,
//     RowsAffected == 1).
//  4. Atomically consumes the authorization code (RowsAffected == 1).
//  5. Persists any prepared V26 opaque refresh token.
//  6. Invalidates all competing provisional candidates, grants, and codes.
func (s *SQLStore) SettleEnrollmentCodeWithOpaqueRefresh(capHash, codeStr, clientID, tenant, route string, refresh *OpaqueRefresh, now time.Time) (*Code, *Enrollment, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := now.UTC()
	nowStr := nowUTC.Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: begin settle enrollment tx: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()

	row := tx.QueryRow(
		`SELECT id, cap_hash, tenant_id, route_id, owner_key_id, label, allowed_scopes,
		        state, claimed_client_id, created_at, expires_at, claimed_at, redeemed_at, revoked_at
		 FROM authz_enrollments
		 WHERE cap_hash=? AND tenant_id=? AND route_id=?`,
		capHash, tenant, route,
	)
	enr, err := scanEnrollmentRow(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrEnrollmentNotFound
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%w: lookup enrollment in settle tx: %v", ErrStoreFault, err)
	}
	if enr.RevokedAt != nil || enr.State == EnrollmentStateRevoked {
		return nil, nil, ErrEnrollmentRevoked
	}
	if enr.State != EnrollmentStateOpen {
		return nil, nil, ErrEnrollmentConsumed
	}
	if !nowUTC.Before(enr.ExpiresAt) {
		return nil, nil, ErrEnrollmentExpired
	}
	if err := verifyEnrollmentOwnerInTx(tx, tenant, route, enr.OwnerKeyID); err != nil {
		return nil, nil, err
	}
	var fedCount int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_visitor_policies
		 WHERE tenant_id=? AND route_id=? AND mode='federated' AND enabled=1 AND revoked_at IS NULL`,
		tenant, route,
	).Scan(&fedCount); err != nil {
		return nil, nil, fmt.Errorf("%w: check visitor policy: %v", ErrStoreFault, err)
	}
	if fedCount > 0 {
		return nil, nil, fmt.Errorf("%w: capability enrollment is prohibited on federated route", ErrFederatedPolicyRequired)
	}
	var isCand int
	if err := tx.QueryRow(
		`SELECT 1 FROM authz_enrollment_candidates WHERE enrollment_id=? AND client_id=? AND tenant_id=? AND route_id=?`,
		enr.ID, clientID, tenant, route,
	).Scan(&isCand); err != nil {
		return nil, nil, ErrEnrollmentClientMismatch
	}
	var clientRevoked sql.NullString
	if err := tx.QueryRow(
		`SELECT revoked_at FROM authz_clients WHERE id=? AND tenant_id=? AND route_id=?`,
		clientID, tenant, route,
	).Scan(&clientRevoked); err != nil {
		return nil, nil, ErrEnrollmentClientMismatch
	}
	if clientRevoked.Valid {
		return nil, nil, ErrEnrollmentRevoked
	}

	var c Code
	var expStr string
	var consumed sql.NullString
	err = tx.QueryRow(
		`SELECT code, client_id, tenant_id, route_id, redirect_uri, challenge, challenge_method, scope, expires_at, consumed_at
		 FROM authz_codes WHERE code=?`,
		codeStr,
	).Scan(&c.Code, &c.ClientID, &c.Tenant, &c.Route, &c.RedirectURI, &c.Challenge, &c.ChallengeMethod, &c.Scope, &expStr, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, fmt.Errorf("%w: unknown authorization code", ErrInvalidGrant)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%w: lookup code in settle tx: %v", ErrStoreFault, err)
	}
	if c.ClientID != clientID || c.Tenant != tenant || c.Route != route {
		return nil, nil, fmt.Errorf("%w: code does not match client or route", ErrInvalidGrant)
	}
	if consumed.Valid {
		return nil, nil, fmt.Errorf("%w: authorization code already consumed", ErrInvalidGrant)
	}
	c.ExpiresAt, err = time.Parse(time.RFC3339Nano, expStr)
	if err != nil || !nowUTC.Before(c.ExpiresAt) {
		return nil, nil, fmt.Errorf("%w: authorization code expired", ErrInvalidGrant)
	}

	pubPol, err := loadPublicationPolicyInTx(tx, tenant, route)
	if err != nil {
		return nil, nil, err
	}
	reqScopes := ParseScopeString(c.Scope)
	if len(reqScopes) == 0 {
		return nil, nil, fmt.Errorf("%w: empty scope", ErrInvalidGrant)
	}
	if ok, bad := ScopeSubset(reqScopes, enr.AllowedScopes); !ok {
		return nil, nil, fmt.Errorf("%w: scope %q exceeds enrollment authority", ErrInvalidGrant, bad)
	}
	if ok, bad := ScopeSubset(reqScopes, pubPol.EffectiveAllowedScopes()); !ok {
		return nil, nil, fmt.Errorf("%w: scope %q exceeds publication authority", ErrInvalidGrant, bad)
	}

	// 1. Atomically consume enrollment.
	resEnr, err := tx.Exec(
		`UPDATE authz_enrollments
		 SET state=?, claimed_client_id=?, claimed_at=COALESCE(claimed_at, ?), redeemed_at=?
		 WHERE id=? AND state=? AND revoked_at IS NULL`,
		EnrollmentStateRedeemed, clientID, nowStr, nowStr, enr.ID, EnrollmentStateOpen,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: redeem enrollment: %v", ErrStoreFault, err)
	}
	if n, _ := resEnr.RowsAffected(); n != 1 {
		return nil, nil, ErrEnrollmentConsumed
	}

	// 2. Atomically activate winning grant (strictly requiring pending -> active, OCL-ENR-006).
	resGrant, err := tx.Exec(
		`UPDATE authz_grants
		 SET status=?, updated_at=?, skip_pairing=0, auth_method=?, allowed_scopes=?
		 WHERE client_id=? AND tenant_id=? AND route_id=? AND status=?`,
		string(GrantActive), nowStr, GrantMethodCapabilityEnrollment, strings.Join(reqScopes, " "),
		clientID, tenant, route, string(GrantPending),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: activate winning grant: %v", ErrStoreFault, err)
	}
	if n, _ := resGrant.RowsAffected(); n != 1 {
		return nil, nil, fmt.Errorf("%w: expected pending provisional grant for client %q", ErrInvalidGrant, clientID)
	}

	// 3. Atomically consume winning authorization code.
	resCode, err := tx.Exec(
		`UPDATE authz_codes SET consumed_at=? WHERE code=? AND consumed_at IS NULL`,
		nowStr, codeStr,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: consume code: %v", ErrStoreFault, err)
	}
	if n, _ := resCode.RowsAffected(); n != 1 {
		return nil, nil, fmt.Errorf("%w: authorization code already consumed", ErrInvalidGrant)
	}

	// 4. Persist prepared V26 opaque refresh token if offline_access was granted.
	if refresh != nil {
		familyID := strings.TrimSpace(refresh.FamilyID)
		if familyID == "" {
			familyID = refresh.TokenHash
		}
		if _, err := tx.Exec(
			`INSERT INTO authz_opaque_refresh(token_hash, family_id, client_id, tenant_id, route_id, scope, expires_at, absolute_expires_at, last_used_at)
			 VALUES(?,?,?,?,?,?,?,?,?)`,
			refresh.TokenHash, familyID, refresh.ClientID, refresh.Tenant, refresh.Route, refresh.Scope,
			refresh.ExpiresAt.UTC().Format(time.RFC3339Nano),
			refresh.AbsoluteExpiresAt.UTC().Format(time.RFC3339Nano),
			refresh.LastUsedAt.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return nil, nil, fmt.Errorf("%w: persist opaque refresh: %v", ErrStoreFault, err)
		}
	}

	// 5. Atomically invalidate all competing provisional registrations & codes.
	candRows, err := tx.Query(
		`SELECT client_id FROM authz_enrollment_candidates WHERE enrollment_id=? AND client_id <> ?`,
		enr.ID, clientID,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: list competing candidates: %v", ErrStoreFault, err)
	}
	var losers []string
	for candRows.Next() {
		var lid string
		if err := candRows.Scan(&lid); err != nil {
			candRows.Close()
			return nil, nil, fmt.Errorf("%w: scan competing candidate: %v", ErrStoreFault, err)
		}
		losers = append(losers, lid)
	}
	if err := candRows.Err(); err != nil {
		candRows.Close()
		return nil, nil, fmt.Errorf("%w: iterate competing candidates: %v", ErrStoreFault, err)
	}
	candRows.Close()
	for _, lid := range losers {
		if _, err := tx.Exec(
			`UPDATE authz_codes SET consumed_at=? WHERE client_id=? AND tenant_id=? AND route_id=? AND consumed_at IS NULL`,
			nowStr, lid, tenant, route,
		); err != nil {
			return nil, nil, fmt.Errorf("%w: invalidate competing code: %v", ErrStoreFault, err)
		}
		if _, err := tx.Exec(
			`UPDATE authz_grants SET status=?, updated_at=?, skip_pairing=0 WHERE client_id=? AND tenant_id=? AND route_id=?`,
			string(GrantRevoked), nowStr, lid, tenant, route,
		); err != nil {
			return nil, nil, fmt.Errorf("%w: revoke competing grant: %v", ErrStoreFault, err)
		}
		if _, err := tx.Exec(
			`UPDATE authz_clients SET revoked_at=COALESCE(revoked_at, ?) WHERE id=? AND tenant_id=?`,
			nowStr, lid, tenant,
		); err != nil {
			return nil, nil, fmt.Errorf("%w: revoke competing client: %v", ErrStoreFault, err)
		}
	}
	if _, err := tx.Exec(`DELETE FROM authz_enrollment_candidates WHERE enrollment_id=?`, enr.ID); err != nil {
		return nil, nil, fmt.Errorf("%w: clear settled candidates: %v", ErrStoreFault, err)
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("%w: commit settle enrollment: %v", ErrStoreFault, err)
	}
	c.ConsumedAt = &nowUTC
	enr.State = EnrollmentStateRedeemed
	enr.ClaimedClientID = clientID
	enr.ClaimedAt = &nowUTC
	enr.RedeemedAt = &nowUTC
	return &c, enr, nil
}

// HasActiveEnrolledResource reports whether clientID is the exact active,
// non-revoked client that redeemed capHash on (tenant, route).
func (s *SQLStore) HasActiveEnrolledResource(clientID, tenant, route, capHash string) (bool, error) {
	if clientID == "" || capHash == "" {
		return false, nil
	}
	var one int
	err := s.db.QueryRow(
		`SELECT 1 FROM authz_enrollments
		 WHERE cap_hash=? AND tenant_id=? AND route_id=?
		   AND state=? AND claimed_client_id=? AND revoked_at IS NULL`,
		capHash, tenant, route, EnrollmentStateRedeemed, clientID,
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: check enrolled resource: %v", ErrStoreFault, err)
	}
	return true, nil
}

// RevokeEnrollmentAuthorized verifies publication ownership, revokes the
// enrollment, invalidates any provisional candidates, and (if already redeemed)
// atomically revokes the winning client, its grant, and its opaque refresh
// family.
func (s *SQLStore) RevokeEnrollmentAuthorized(auth PublicationMutationAuthority, enrollmentID string, now time.Time) (*ClientRevocationResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := now.UTC().Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("%w: begin revoke enrollment tx: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()

	if err := verifyEnrollmentOwnerInTx(tx, auth.TenantID, auth.RouteID, auth.OwnerKeyID); err != nil {
		return nil, err
	}
	var claimedClientID string
	err = tx.QueryRow(
		`SELECT claimed_client_id FROM authz_enrollments WHERE id=? AND tenant_id=? AND route_id=?`,
		enrollmentID, auth.TenantID, auth.RouteID,
	).Scan(&claimedClientID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnrollmentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("%w: lookup enrollment for revoke: %v", ErrStoreFault, err)
	}
	if _, err := tx.Exec(
		`UPDATE authz_enrollments SET state=?, revoked_at=COALESCE(revoked_at, ?) WHERE id=? AND tenant_id=? AND route_id=?`,
		EnrollmentStateRevoked, nowStr, enrollmentID, auth.TenantID, auth.RouteID,
	); err != nil {
		return nil, fmt.Errorf("%w: revoke enrollment: %v", ErrStoreFault, err)
	}

	// Revoke any unredeemed provisional candidates too.
	candRows, err := tx.Query(`SELECT client_id FROM authz_enrollment_candidates WHERE enrollment_id=?`, enrollmentID)
	if err != nil {
		return nil, fmt.Errorf("%w: list enrollment candidates for revoke: %v", ErrStoreFault, err)
	}
	var cands []string
	for candRows.Next() {
		var cid string
		if err := candRows.Scan(&cid); err != nil {
			candRows.Close()
			return nil, fmt.Errorf("%w: scan candidate for revoke: %v", ErrStoreFault, err)
		}
		cands = append(cands, cid)
	}
	if err := candRows.Err(); err != nil {
		candRows.Close()
		return nil, fmt.Errorf("%w: iterate candidates for revoke: %v", ErrStoreFault, err)
	}
	candRows.Close()
	for _, cid := range cands {
		if _, err := tx.Exec(`UPDATE authz_codes SET consumed_at=? WHERE client_id=? AND tenant_id=? AND route_id=? AND consumed_at IS NULL`, nowStr, cid, auth.TenantID, auth.RouteID); err != nil {
			return nil, fmt.Errorf("%w: consume codes for candidate %s: %v", ErrStoreFault, cid, err)
		}
		if _, err := tx.Exec(`UPDATE authz_grants SET status=?, updated_at=?, skip_pairing=0 WHERE client_id=? AND tenant_id=? AND route_id=?`, string(GrantRevoked), nowStr, cid, auth.TenantID, auth.RouteID); err != nil {
			return nil, fmt.Errorf("%w: revoke grant for candidate %s: %v", ErrStoreFault, cid, err)
		}
		if _, err := tx.Exec(`UPDATE authz_clients SET revoked_at=COALESCE(revoked_at, ?) WHERE id=? AND tenant_id=?`, nowStr, cid, auth.TenantID); err != nil {
			return nil, fmt.Errorf("%w: revoke candidate client %s: %v", ErrStoreFault, cid, err)
		}
	}
	if _, err := tx.Exec(`DELETE FROM authz_enrollment_candidates WHERE enrollment_id=?`, enrollmentID); err != nil {
		return nil, fmt.Errorf("%w: clear candidates on revoke: %v", ErrStoreFault, err)
	}

	out := &ClientRevocationResult{
		ClientID: claimedClientID,
		TenantID: auth.TenantID,
		RouteID:  auth.RouteID,
	}
	if claimedClientID != "" {
		rRef, err := tx.Exec(
			`UPDATE authz_opaque_refresh SET revoked_at=? WHERE client_id=? AND tenant_id=? AND route_id=? AND revoked_at IS NULL`,
			nowStr, claimedClientID, auth.TenantID, auth.RouteID,
		)
		if err != nil {
			return nil, fmt.Errorf("%w: revoke enrollment refresh: %v", ErrStoreFault, err)
		}
		if n, _ := rRef.RowsAffected(); n > 0 {
			out.RevokedOpaqueRefresh = int(n)
		}
		rGrant, err := tx.Exec(
			`UPDATE authz_grants SET status=?, updated_at=?, skip_pairing=0 WHERE client_id=? AND tenant_id=? AND route_id=?`,
			string(GrantRevoked), nowStr, claimedClientID, auth.TenantID, auth.RouteID,
		)
		if err != nil {
			return nil, fmt.Errorf("%w: revoke enrollment grant: %v", ErrStoreFault, err)
		}
		if n, _ := rGrant.RowsAffected(); n > 0 {
			out.RevokedGrant = true
		}
		rClient, err := tx.Exec(
			`UPDATE authz_clients SET revoked_at=COALESCE(revoked_at, ?) WHERE id=? AND tenant_id=?`,
			nowStr, claimedClientID, auth.TenantID,
		)
		if err != nil {
			return nil, fmt.Errorf("%w: revoke enrollment client: %v", ErrStoreFault, err)
		}
		if n, _ := rClient.RowsAffected(); n > 0 {
			out.RevokedClient = true
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("%w: commit revoke enrollment: %v", ErrStoreFault, err)
	}
	return out, nil
}

// PruneExpiredEnrollmentState cleans up abandoned provisional candidate links
// and pending grants for expired, unredeemed enrollments without deleting
// established redeemed connections or revocation tombstones (OCL-ENR-008).
func (s *SQLStore) PruneExpiredEnrollmentState(now time.Time) (int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := now.UTC().Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("%w: begin prune enrollment tx: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()

	rows, err := tx.Query(
		`SELECT c.enrollment_id, c.client_id, c.tenant_id, c.route_id
		 FROM authz_enrollment_candidates c
		 JOIN authz_enrollments e ON e.id = c.enrollment_id
		 WHERE e.state = ? AND e.expires_at <= ?`,
		EnrollmentStateOpen, nowStr,
	)
	if err != nil {
		return 0, fmt.Errorf("%w: list expired candidates: %v", ErrStoreFault, err)
	}
	type cand struct{ enrID, clientID, tenantID, routeID string }
	var expired []cand
	for rows.Next() {
		var x cand
		if err := rows.Scan(&x.enrID, &x.clientID, &x.tenantID, &x.routeID); err != nil {
			rows.Close()
			return 0, fmt.Errorf("%w: scan expired candidate: %v", ErrStoreFault, err)
		}
		expired = append(expired, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("%w: iterate expired candidates: %v", ErrStoreFault, err)
	}
	for _, x := range expired {
		if _, err := tx.Exec(`DELETE FROM authz_enrollment_candidates WHERE enrollment_id=? AND client_id=?`, x.enrID, x.clientID); err != nil {
			return 0, fmt.Errorf("%w: delete expired candidate link %s/%s: %v", ErrStoreFault, x.enrID, x.clientID, err)
		}
		if _, err := tx.Exec(`DELETE FROM authz_grants WHERE client_id=? AND tenant_id=? AND route_id=? AND status='pending'`, x.clientID, x.tenantID, x.routeID); err != nil {
			return 0, fmt.Errorf("%w: delete expired pending grant %s: %v", ErrStoreFault, x.clientID, err)
		}
		if _, err := tx.Exec(`DELETE FROM authz_clients WHERE id=? AND tenant_id=? AND route_id=? AND revoked_at IS NULL AND NOT EXISTS (SELECT 1 FROM authz_grants g WHERE g.client_id=authz_clients.id)`, x.clientID, x.tenantID, x.routeID); err != nil {
			return 0, fmt.Errorf("%w: delete expired provisional client %s: %v", ErrStoreFault, x.clientID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("%w: commit prune enrollment: %v", ErrStoreFault, err)
	}
	return len(expired), nil
}
