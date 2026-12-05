package authz

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// GetPublicationPolicy loads and strictly validates the durable publication
// authority policy for (tenant, route), returning the conservative MCP default
// ONLY when no explicit row exists (sql.ErrNoRows). Corrupt rows and storage
// errors fail closed (OCL-R13-001, OCL-R14-004).
func (s *SQLStore) GetPublicationPolicy(tenant, route string) (*PublicationAuthorityPolicy, error) {
	var (
		purpose       string
		allowedScopes string
		revision      int64
		updatedAt     string
	)
	err := s.db.QueryRow(
		`SELECT purpose, allowed_scopes, revision, updated_at
		 FROM authz_publication_policies WHERE tenant_id=? AND route_id=?`,
		tenant, route,
	).Scan(&purpose, &allowedScopes, &revision, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		def := DefaultPublicationAuthorityPolicy(tenant, route)
		return &def, nil
	}
	if err != nil {
		return nil, fmt.Errorf("authz: get publication policy: %w", err)
	}
	return DecodeStoredPublicationPolicy(tenant, route, purpose, allowedScopes, revision, updatedAt)
}

// verifyPublicationAuthorityInTx validates inside the mutation transaction
// that the initiating key is active (not revoked) and still owns the unrevoked
// publication (OCL-R15-006).
func verifyPublicationAuthorityInTx(tx *sql.Tx, auth PublicationMutationAuthority) error {
	if auth.OwnerKeyID == "" {
		return nil
	}
	var keyStatus string
	var keyRevoked sql.NullString
	err := tx.QueryRow(
		`SELECT status, revoked_at FROM agent_keys WHERE id=? AND tenant_id=?`,
		auth.OwnerKeyID, auth.TenantID,
	).Scan(&keyStatus, &keyRevoked)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: unknown key %q", ErrAuthorityRevoked, auth.OwnerKeyID)
	}
	if err != nil {
		return fmt.Errorf("%w: verify key authority: %v", ErrStoreFault, err)
	}
	if keyStatus != "active" || keyRevoked.Valid {
		return fmt.Errorf("%w: key %q is not active", ErrAuthorityRevoked, auth.OwnerKeyID)
	}
	var pubExists int
	err = tx.QueryRow(
		`SELECT 1 FROM mcp_publications WHERE route_id=? AND tenant_id=? AND owner_key_id=? AND revoked_at IS NULL`,
		auth.RouteID, auth.TenantID, auth.OwnerKeyID,
	).Scan(&pubExists)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: route %q", ErrPublicationNotFound, auth.RouteID)
	}
	if err != nil {
		return fmt.Errorf("%w: verify publication ownership: %v", ErrStoreFault, err)
	}
	return nil
}

// SetPublicationPolicy validates and durably persists the publication authority
// policy for (tenant, route), atomically incrementing its monotonic revision
// AND permanently pruning any client grant allowed_scopes that exceed the new
// publication scope ceiling so later policy restoration cannot silently
// reactivate previously removed privileged permissions (OCL-R13-001,
// OCL-R14-003).
func (s *SQLStore) SetPublicationPolicy(p PublicationAuthorityPolicy) (*PublicationAuthorityPolicy, error) {
	return s.SetPublicationPolicyAuthorized(PublicationMutationAuthority{
		TenantID: p.TenantID,
		RouteID:  p.RouteID,
	}, p)
}

// SetPublicationPolicyAuthorized validates ownership, active key authority,
// and optional expected revision inside the SAME transaction that updates the
// publication policy and permanently prunes affected grants (OCL-R15-006/007).
func (s *SQLStore) SetPublicationPolicyAuthorized(auth PublicationMutationAuthority, p PublicationAuthorityPolicy) (*PublicationAuthorityPolicy, error) {
	if auth.TenantID != "" {
		p.TenantID = auth.TenantID
	}
	if auth.RouteID != "" {
		p.RouteID = auth.RouteID
	}
	if err := ValidatePublicationPolicy(p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	norm := NormalizeScopeList(p.AllowedScopes)
	scopeStr := strings.Join(norm, " ")
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("%w: begin set publication policy: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()

	if err := verifyPublicationAuthorityInTx(tx, auth); err != nil {
		return nil, err
	}

	var rev int64
	err = tx.QueryRow(
		`SELECT revision FROM authz_publication_policies WHERE tenant_id=? AND route_id=?`,
		p.TenantID, p.RouteID,
	).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		if auth.ExpectedRev != nil && *auth.ExpectedRev != 0 {
			return nil, fmt.Errorf("%w: expected revision %d, current is 0", ErrAuthorityConflict, *auth.ExpectedRev)
		}
		rev = 1
		if _, err := tx.Exec(
			`INSERT INTO authz_publication_policies(tenant_id, route_id, purpose, allowed_scopes, revision, updated_at)
			 VALUES(?,?,?,?,?,?)`,
			p.TenantID, p.RouteID, string(p.Purpose), scopeStr, rev, nowStr,
		); err != nil {
			return nil, fmt.Errorf("%w: insert publication policy: %v", ErrStoreFault, err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("%w: lookup publication policy: %v", ErrStoreFault, err)
	} else {
		if auth.ExpectedRev != nil && uint64(rev) != *auth.ExpectedRev {
			return nil, fmt.Errorf("%w: expected revision %d, current is %d", ErrAuthorityConflict, *auth.ExpectedRev, rev)
		}
		rev++
		if _, err := tx.Exec(
			`UPDATE authz_publication_policies SET purpose=?, allowed_scopes=?, revision=?, updated_at=?
			 WHERE tenant_id=? AND route_id=?`,
			string(p.Purpose), scopeStr, rev, nowStr, p.TenantID, p.RouteID,
		); err != nil {
			return nil, fmt.Errorf("%w: update publication policy: %v", ErrStoreFault, err)
		}
	}

	// OCL-R14-003: Permanently prune client grant scopes that exceed the new
	// publication scope ceiling inside the same transaction.
	type grantRow struct {
		clientID string
		raw      string
	}
	rows, err := tx.Query(
		`SELECT client_id, COALESCE(allowed_scopes, '') FROM authz_grants WHERE tenant_id=? AND route_id=?`,
		p.TenantID, p.RouteID,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: list grants for policy prune: %v", ErrStoreFault, err)
	}
	var toCheck []grantRow
	for rows.Next() {
		var gr grantRow
		if err := rows.Scan(&gr.clientID, &gr.raw); err != nil {
			rows.Close()
			return nil, fmt.Errorf("%w: scan grant for policy prune: %v", ErrStoreFault, err)
		}
		toCheck = append(toCheck, gr)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("%w: iterate grants for policy prune: %v", ErrStoreFault, err)
	}
	rows.Close()

	var prunedClients []string
	for _, gr := range toCheck {
		var cur []string
		parsed := ParseScopeString(gr.raw)
		if len(parsed) == 0 {
			cur = DefaultGrantAllowedScopes()
		} else if len(parsed) == 1 && parsed[0] == NoGrantScopesSentinel {
			cur = nil
		} else {
			cur = parsed
		}
		if ok, _ := ScopeSubset(cur, norm); !ok {
			pruned := IntersectScopes(cur, norm)
			newRaw := NoGrantScopesSentinel
			if len(pruned) > 0 {
				newRaw = strings.Join(pruned, " ")
			}
			if _, err := tx.Exec(
				`UPDATE authz_grants SET allowed_scopes=?, updated_at=? WHERE client_id=? AND tenant_id=? AND route_id=?`,
				newRaw, nowStr, gr.clientID, p.TenantID, p.RouteID,
			); err != nil {
				return nil, fmt.Errorf("%w: prune grant allowed_scopes for %q: %v", ErrStoreFault, gr.clientID, err)
			}
			prunedClients = append(prunedClients, gr.clientID)
		}
	}

	// OCL-ENR-009: Permanently prune or revoke unredeemed enrollments whose
	// allowed_scopes exceed the reduced publication policy, and invalidate any
	// unconsumed authorization codes that exceed the new scope ceiling.
	type enrScopeRow struct {
		id  string
		raw string
	}
	enrRows, err := tx.Query(
		`SELECT id, allowed_scopes FROM authz_enrollments WHERE tenant_id=? AND route_id=? AND state=? AND revoked_at IS NULL`,
		p.TenantID, p.RouteID, EnrollmentStateOpen,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: list open enrollments for policy prune: %v", ErrStoreFault, err)
	}
	var openEnrs []enrScopeRow
	for enrRows.Next() {
		var er enrScopeRow
		if err := enrRows.Scan(&er.id, &er.raw); err != nil {
			enrRows.Close()
			return nil, fmt.Errorf("%w: scan open enrollment for policy prune: %v", ErrStoreFault, err)
		}
		openEnrs = append(openEnrs, er)
	}
	enrRows.Close()
	for _, er := range openEnrs {
		cur := ParseScopeString(er.raw)
		if ok, _ := ScopeSubset(cur, norm); !ok {
			pruned := IntersectScopes(cur, norm)
			if len(pruned) == 0 {
				if _, err := tx.Exec(
					`UPDATE authz_enrollments SET state=?, revoked_at=COALESCE(revoked_at, ?) WHERE id=?`,
					EnrollmentStateRevoked, nowStr, er.id,
				); err != nil {
					return nil, fmt.Errorf("%w: revoke over-scoped enrollment %q: %v", ErrStoreFault, er.id, err)
				}
			} else {
				if _, err := tx.Exec(
					`UPDATE authz_enrollments SET allowed_scopes=? WHERE id=?`,
					strings.Join(pruned, " "), er.id,
				); err != nil {
					return nil, fmt.Errorf("%w: prune enrollment scopes %q: %v", ErrStoreFault, er.id, err)
				}
			}
		}
	}
	type codeScopeRow struct {
		code string
		raw  string
	}
	codeRows, err := tx.Query(
		`SELECT code, scope FROM authz_codes WHERE tenant_id=? AND route_id=? AND consumed_at IS NULL`,
		p.TenantID, p.RouteID,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: list active codes for policy prune: %v", ErrStoreFault, err)
	}
	var openCodes []codeScopeRow
	for codeRows.Next() {
		var cr codeScopeRow
		if err := codeRows.Scan(&cr.code, &cr.raw); err != nil {
			codeRows.Close()
			return nil, fmt.Errorf("%w: scan active code for policy prune: %v", ErrStoreFault, err)
		}
		openCodes = append(openCodes, cr)
	}
	codeRows.Close()
	for _, cr := range openCodes {
		if ok, _ := ScopeSubset(ParseScopeString(cr.raw), norm); !ok {
			if _, err := tx.Exec(`UPDATE authz_codes SET consumed_at=? WHERE code=? AND consumed_at IS NULL`, nowStr, cr.code); err != nil {
				return nil, fmt.Errorf("%w: invalidate over-scoped code: %v", ErrStoreFault, err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("%w: commit publication policy: %v", ErrStoreFault, err)
	}
	return &PublicationAuthorityPolicy{
		TenantID:      p.TenantID,
		RouteID:       p.RouteID,
		Purpose:       p.Purpose,
		AllowedScopes: norm,
		Revision:      uint64(rev),
		UpdatedAt:     now,
		PrunedClients: prunedClients,
	}, nil
}

// SetGrantAllowedScopes atomically loads the route's current
// PublicationAuthorityPolicy, validates that every requested scope is a subset
// of the publication policy, and updates the client grant's allowed_scopes
// inside ONE SQLite transaction (OCL-R13-002, OCL-R14-002).
func (s *SQLStore) SetGrantAllowedScopes(clientID, tenant, route string, scopes []string) (*GrantScopeMutationResult, error) {
	return s.SetGrantAllowedScopesAuthorized(PublicationMutationAuthority{
		TenantID: tenant,
		RouteID:  route,
	}, clientID, scopes)
}

// SetGrantAllowedScopesAuthorized validates ownership, active key authority,
// optional expected policy revision, and scope subset inside ONE SQLite
// transaction (OCL-R15-006/007).
func (s *SQLStore) SetGrantAllowedScopesAuthorized(auth PublicationMutationAuthority, clientID string, scopes []string) (*GrantScopeMutationResult, error) {
	norm := NormalizeScopeList(scopes)
	if len(norm) == 0 {
		return nil, fmt.Errorf("%w: grant allowed_scopes cannot be empty", ErrInvalidInput)
	}
	for _, sc := range norm {
		if sc == NoGrantScopesSentinel {
			return nil, fmt.Errorf("%w: reserved scope %q is not assignable", ErrInvalidInput, sc)
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("%w: begin set grant allowed_scopes: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()

	if err := verifyPublicationAuthorityInTx(tx, auth); err != nil {
		return nil, err
	}
	pubPol, err := loadPublicationPolicyInTx(tx, auth.TenantID, auth.RouteID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStoreFault, err)
	}
	if auth.ExpectedRev != nil && pubPol.Revision != *auth.ExpectedRev {
		return nil, fmt.Errorf("%w: expected policy revision %d, current is %d", ErrAuthorityConflict, *auth.ExpectedRev, pubPol.Revision)
	}
	if ok, bad := ScopeSubset(norm, pubPol.EffectiveAllowedScopes()); !ok {
		return nil, fmt.Errorf("%w: scope %q is not permitted by publication authority policy", ErrInvalidInput, bad)
	}
	// Agent identities never change scope through the generic grant path
	// (OCL-R28-003): an agent grant is created with exactly the agent access
	// scope and agent_credential provenance; assigning different scopes here
	// (especially management scopes on management-purpose publications,
	// which the forwarder maps into trusted upstream authority) would bypass
	// the agent issuance policy. Revoke the agent identity instead.
	var clientMode string
	if err := tx.QueryRow(
		`SELECT client_mode FROM authz_clients WHERE id=? AND tenant_id=? AND route_id=?`,
		clientID, auth.TenantID, auth.RouteID,
	).Scan(&clientMode); err != nil {
		return nil, fmt.Errorf("%w: lookup client for grant scope mutation: %v", ErrStoreFault, err)
	}
	if clientMode == ClientModeAgent {
		return nil, fmt.Errorf("%w: agent client %q scopes are immutable through the generic grant path", ErrInvalidInput, clientID)
	}
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	res, err := tx.Exec(
		`UPDATE authz_grants SET allowed_scopes=?, updated_at=? WHERE client_id=? AND tenant_id=? AND route_id=?`,
		strings.Join(norm, " "), nowStr, clientID, auth.TenantID, auth.RouteID,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: set grant allowed_scopes: %v", ErrStoreFault, err)
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return nil, fmt.Errorf("%w: grant not found for client %q", ErrNotFound, clientID)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("%w: commit set grant allowed_scopes: %v", ErrStoreFault, err)
	}
	return &GrantScopeMutationResult{
		TenantID:       auth.TenantID,
		RouteID:        auth.RouteID,
		ClientID:       clientID,
		AllowedScopes:  norm,
		PolicyRevision: pubPol.Revision,
		UpdatedAt:      now,
	}, nil
}

// RevokeClientAuthority atomically verifies publication ownership + active key
// authority and revokes the client's opaque refresh tokens, route grant, and
// client identity inside ONE SQLite transaction (OCL-R15-005, OCL-R15-006).
// Any failure rolls back the entire transaction so partial revocation states
// cannot occur.
func (s *SQLStore) RevokeClientAuthority(auth PublicationMutationAuthority, clientID string) (*ClientRevocationResult, error) {
	if strings.TrimSpace(clientID) == "" {
		return nil, fmt.Errorf("%w: client_id is required", ErrInvalidInput)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("%w: begin client revocation: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()

	if err := verifyPublicationAuthorityInTx(tx, auth); err != nil {
		return nil, err
	}
	var cTenant, cRoute, cMode string
	var cRevoked sql.NullString
	err = tx.QueryRow(
		`SELECT tenant_id, route_id, client_mode, revoked_at FROM authz_clients WHERE id=?`,
		clientID,
	).Scan(&cTenant, &cRoute, &cMode, &cRevoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: unknown client %q", ErrNotFound, clientID)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: lookup client: %v", ErrStoreFault, err)
	}
	if cTenant != auth.TenantID || cRoute != auth.RouteID {
		return nil, fmt.Errorf("%w: client %q does not belong to route %q", ErrNotFound, clientID, auth.RouteID)
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	refRes, err := tx.Exec(
		`UPDATE authz_opaque_refresh SET revoked_at=? WHERE client_id=? AND revoked_at IS NULL`,
		nowStr, clientID,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: revoke opaque refresh: %v", ErrStoreFault, err)
	}
	refN, _ := refRes.RowsAffected()

	grantRes, err := tx.Exec(
		`UPDATE authz_grants SET status=?, updated_at=? WHERE client_id=? AND tenant_id=? AND route_id=? AND status<>?`,
		string(GrantRevoked), nowStr, clientID, auth.TenantID, auth.RouteID, string(GrantRevoked),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: revoke grant: %v", ErrStoreFault, err)
	}
	grantN, _ := grantRes.RowsAffected()

	cliRes, err := tx.Exec(
		`UPDATE authz_clients SET revoked_at=? WHERE id=? AND revoked_at IS NULL`,
		nowStr, clientID,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: revoke client: %v", ErrStoreFault, err)
	}
	cliN, _ := cliRes.RowsAffected()

	// OCL-R29-005: revoking an agent-mode client's authority also revokes
	// every agent credential bound to it, in the SAME transaction (MemStore
	// parity). Tombstones are preserved via COALESCE so quota accounting and
	// restore protection see durable revocation state.
	credN := 0
	if cMode == string(ClientModeAgent) {
		credRes, cerr := tx.Exec(
			`UPDATE authz_agent_credentials SET revoked_at=COALESCE(revoked_at, ?)
			 WHERE client_id=? AND tenant_id=? AND route_id=? AND revoked_at IS NULL`,
			nowStr, clientID, auth.TenantID, auth.RouteID,
		)
		if cerr != nil {
			return nil, fmt.Errorf("%w: revoke agent credentials: %v", ErrStoreFault, cerr)
		}
		credN64, err := credRes.RowsAffected()
		if err != nil {
			return nil, fmt.Errorf("%w: count newly revoked agent credentials: %v", ErrStoreFault, err)
		}
		credN = int(credN64)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("%w: commit client revocation: %v", ErrStoreFault, err)
	}
	return &ClientRevocationResult{
		ClientID:                clientID,
		TenantID:                auth.TenantID,
		RouteID:                 auth.RouteID,
		RevokedOpaqueRefresh:    int(refN),
		RevokedGrant:            grantN > 0,
		RevokedClient:           cliN > 0,
		RevokedAgentCredentials: credN,
	}, nil
}
