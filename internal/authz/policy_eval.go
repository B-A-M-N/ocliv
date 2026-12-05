package authz

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// evaluateGrantPolicySnapshot is the single pure policy evaluator shared by
// SQLite credential transactions, MemStore credential transactions, and live
// grant admission (OCL-R8-012, OCL-R8-013).
func evaluateGrantPolicySnapshot(g *Grant, vp *VisitorAuthPolicy, tp *ClientTrustPolicy) error {
	if g == nil || g.Status != GrantActive {
		return fmt.Errorf("%w: client grant is not active", ErrInvalidGrant)
	}
	if vp.IsActiveFederated() {
		if g.Provenance.Method != GrantMethodFederatedOIDC {
			return fmt.Errorf("%w: %w: non-federated grant (%s) cannot access federated route", ErrInvalidGrant, ErrFederatedPolicyRequired, g.Provenance.Method)
		}
		if !vp.AllowsSubject(g.Provenance.OwnerIssuer, g.Provenance.OwnerSubject) {
			return fmt.Errorf("%w: federated resource-owner subject is no longer authorized", ErrInvalidGrant)
		}
		if vp.ClientPolicy != "" && g.Provenance.TrustPolicyID == "" {
			return fmt.Errorf("%w: federated grant missing required client_policy trust binding", ErrInvalidGrant)
		}
	} else if g.Provenance.Method == GrantMethodFederatedOIDC {
		return fmt.Errorf("%w: federated visitor auth policy is no longer active", ErrInvalidGrant)
	}
	if g.Provenance.TrustPolicyID != "" {
		if tp == nil || !tp.Enabled || tp.RevokedAt != nil {
			return fmt.Errorf("%w: trust policy %q has been revoked", ErrInvalidGrant, g.Provenance.TrustPolicyID)
		}
		if vp.IsActiveFederated() && vp.ClientPolicy != "" && vp.ClientPolicy != "custom" && tp.Kind != vp.ClientPolicy {
			return fmt.Errorf("%w: trust policy kind mismatch", ErrInvalidGrant)
		}
	}
	return nil
}

// loadPublicationPolicyInTx loads and strictly validates the durable
// PublicationAuthorityPolicy for (tenant, route) inside an existing SQLite
// transaction (OCL-R14-001, OCL-R14-004). Only sql.ErrNoRows returns the
// conservative legacy MCP default; corrupt rows and storage errors fail closed.
func loadPublicationPolicyInTx(tx *sql.Tx, tenant, route string) (*PublicationAuthorityPolicy, error) {
	var (
		purpose       string
		allowedScopes string
		revision      int64
		updatedAt     string
	)
	err := tx.QueryRow(
		`SELECT purpose, allowed_scopes, revision, updated_at
		 FROM authz_publication_policies WHERE tenant_id=? AND route_id=?`,
		tenant, route,
	).Scan(&purpose, &allowedScopes, &revision, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		def := DefaultPublicationAuthorityPolicy(tenant, route)
		return &def, nil
	}
	if err != nil {
		return nil, fmt.Errorf("authz: lookup publication policy in tx: %w", err)
	}
	return DecodeStoredPublicationPolicy(tenant, route, purpose, allowedScopes, revision, updatedAt)
}

// validateLiveAuthorityInTx loads the live client, grant (including
// allowed_scopes), durable publication authority policy, visitor policy, and
// dependent trust policy inside an existing SQLite transaction (zero nested
// connections), evaluates them through evaluateGrantPolicySnapshot and
// ValidateScopeAuthority, and distinguishes sql.ErrNoRows (ErrInvalidGrant)
// from storage/integrity errors (OCL-R8-012, OCL-R8-013, OCL-R8-015,
// OCL-R14-001, OCL-R14-004).
func validateLiveAuthorityInTx(tx *sql.Tx, clientID, tenant, route, requestedScope string) error {
	var clientRevoked sql.NullString
	if err := tx.QueryRow(`SELECT revoked_at FROM authz_clients WHERE id=?`, clientID).Scan(&clientRevoked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: unknown client %q", ErrInvalidGrant, clientID)
		}
		return fmt.Errorf("authz: lookup client in tx: %w", err)
	}
	if clientRevoked.Valid {
		return fmt.Errorf("%w: client revoked", ErrInvalidGrant)
	}

	var (
		g             Grant
		grantStatus   string
		allowedScopes string
	)
	g.ClientID = clientID
	g.Tenant = tenant
	g.Route = route
	if err := tx.QueryRow(
		`SELECT status, auth_method, trust_policy_id, owner_issuer, owner_subject, COALESCE(allowed_scopes, '')
		 FROM authz_grants WHERE client_id=? AND tenant_id=? AND route_id=?`,
		clientID, tenant, route,
	).Scan(&grantStatus, &g.Provenance.Method, &g.Provenance.TrustPolicyID, &g.Provenance.OwnerIssuer, &g.Provenance.OwnerSubject, &allowedScopes); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: client grant not found", ErrInvalidGrant)
		}
		return fmt.Errorf("authz: lookup grant in tx: %w", err)
	}
	g.Status = GrantStatus(grantStatus)
	if parsed := ParseScopeString(allowedScopes); len(parsed) > 0 {
		g.AllowedScopes = parsed
	} else {
		g.AllowedScopes = DefaultGrantAllowedScopes()
	}

	pubPol, pubErr := loadPublicationPolicyInTx(tx, tenant, route)
	if pubErr != nil {
		return pubErr
	}

	var vp *VisitorAuthPolicy
	var vpMode, vpIssuer, vpAllowedJSON, vpClientPolicy string
	var vpEnabled int
	var vpRevoked sql.NullString
	vpErr := tx.QueryRow(
		`SELECT mode, issuer, allowed_subjects_json, client_policy, enabled, revoked_at
		 FROM authz_visitor_policies WHERE tenant_id=? AND route_id=?`,
		tenant, route,
	).Scan(&vpMode, &vpIssuer, &vpAllowedJSON, &vpClientPolicy, &vpEnabled, &vpRevoked)
	if vpErr == nil && vpEnabled != 0 && !vpRevoked.Valid {
		var allowedSubs []string
		if err := json.Unmarshal([]byte(vpAllowedJSON), &allowedSubs); err != nil {
			return fmt.Errorf("authz: corrupt stored visitor policy allowed_subjects JSON: %w", err)
		}
		vp = &VisitorAuthPolicy{
			TenantID:        tenant,
			RouteID:         route,
			Mode:            vpMode,
			Issuer:          vpIssuer,
			AllowedSubjects: allowedSubs,
			ClientPolicy:    vpClientPolicy,
			Enabled:         true,
		}
	} else if vpErr != nil && !errors.Is(vpErr, sql.ErrNoRows) {
		return fmt.Errorf("authz: lookup visitor policy in tx: %w", vpErr)
	}

	var tp *ClientTrustPolicy
	if g.Provenance.TrustPolicyID != "" {
		var tpKind string
		var tpEnabled int
		var tpRevoked sql.NullString
		tpErr := tx.QueryRow(
			`SELECT kind, enabled, revoked_at FROM authz_trust_policies WHERE id=? AND tenant_id=? AND route_id=?`,
			g.Provenance.TrustPolicyID, tenant, route,
		).Scan(&tpKind, &tpEnabled, &tpRevoked)
		if tpErr == nil && tpEnabled != 0 && !tpRevoked.Valid {
			tp = &ClientTrustPolicy{
				ID:       g.Provenance.TrustPolicyID,
				TenantID: tenant,
				RouteID:  route,
				Kind:     tpKind,
				Enabled:  true,
			}
		} else if tpErr != nil && !errors.Is(tpErr, sql.ErrNoRows) {
			return fmt.Errorf("authz: lookup trust policy in tx: %w", tpErr)
		}
	}

	if err := evaluateGrantPolicySnapshot(&g, vp, tp); err != nil {
		return err
	}
	return ValidateScopeAuthority(requestedScope, &g, pubPol)
}
