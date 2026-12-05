package relay

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/lease"
)

// AuthorityMutationKind identifies the committed security-state mutation that
// drives deterministic active-stream invalidation (OCL-R14-009, ARCH-002).
type AuthorityMutationKind string

const (
	AuthorityMutationPublicationPolicy  AuthorityMutationKind = "publication_policy"
	AuthorityMutationGrantScopes        AuthorityMutationKind = "grant_scopes"
	AuthorityMutationClientRevoke       AuthorityMutationKind = "client_revoke"
	AuthorityMutationTokenRevoke        AuthorityMutationKind = "token_revoke"
	AuthorityMutationVisitorPolicy      AuthorityMutationKind = "visitor_policy"
	AuthorityMutationTrustPolicy        AuthorityMutationKind = "trust_policy"
	AuthorityMutationPublicationDisable AuthorityMutationKind = "publication_disable"
	AuthorityMutationPublicationDelete  AuthorityMutationKind = "publication_delete"
	// AuthorityMutationAgentCredential terminates streams authenticated by
	// one agent API credential (rotation or revocation, OCL-AGENT-005).
	AuthorityMutationAgentCredential AuthorityMutationKind = "agent_credential"
)

// AuthorityMutationResult is the canonical committed output of an authorized
// mutation (OCL-R14-009):
//
//	Authorized mutation -> Durable commit -> AuthorityMutationResult -> Affected-session invalidation
type AuthorityMutationResult struct {
	Kind             AuthorityMutationKind
	TenantID         string
	RouteID          string
	ClientID         string
	TokenID          string
	CredentialID     string
	PolicyRevision   uint64
	PrunedClients    []string
	CancelledStreams int
}

// invalidationTarget maps a committed AuthorityMutationResult deterministically
// to the exact stream-invalidation scope without requiring HTTP handlers to
// reconstruct mutation semantics.
func (r AuthorityMutationResult) invalidationTarget() AuthorityInvalidationTarget {
	switch r.Kind {
	case AuthorityMutationTokenRevoke:
		return AuthorityInvalidationTarget{
			Kind:     AuthorityInvalidationToken,
			TenantID: r.TenantID,
			RouteID:  r.RouteID,
			TokenID:  r.TokenID,
		}
	case AuthorityMutationAgentCredential:
		return AuthorityInvalidationTarget{
			Kind:         AuthorityInvalidationCredential,
			TenantID:     r.TenantID,
			RouteID:      r.RouteID,
			CredentialID: r.CredentialID,
		}
	case AuthorityMutationClientRevoke:
		return AuthorityInvalidationTarget{
			Kind:     AuthorityInvalidationClient,
			TenantID: r.TenantID,
			RouteID:  r.RouteID,
			ClientID: r.ClientID,
		}
	case AuthorityMutationPublicationDisable, AuthorityMutationPublicationDelete:
		return AuthorityInvalidationTarget{
			Kind:     AuthorityInvalidationRoute,
			TenantID: r.TenantID,
			RouteID:  r.RouteID,
		}
	case AuthorityMutationPublicationPolicy, AuthorityMutationGrantScopes, AuthorityMutationTrustPolicy, AuthorityMutationVisitorPolicy:
		return AuthorityInvalidationTarget{
			Kind:     AuthorityInvalidationPolicyEval,
			TenantID: r.TenantID,
			RouteID:  r.RouteID,
			ClientID: r.ClientID,
		}
	default:
		return AuthorityInvalidationTarget{
			Kind:     AuthorityInvalidationRoute,
			TenantID: r.TenantID,
			RouteID:  r.RouteID,
		}
	}
}

// applyCommittedAuthorityInvalidation executes deterministic stream invalidation
// from a committed AuthorityMutationResult and stamps CancelledStreams.
func (s *Server) applyCommittedAuthorityInvalidation(res AuthorityMutationResult) AuthorityMutationResult {
	if s == nil {
		return res
	}
	res.CancelledStreams = s.invalidateCommittedAuthority(res.invalidationTarget())
	return res
}

type authorityOpError struct {
	status               int
	msg                  string
	committedUnconfirmed bool
}

func (e *authorityOpError) Error() string { return e.msg }

func classifyAuthorityError(err error) *authorityOpError {
	if err == nil {
		return nil
	}
	var aerr *authorityOpError
	if errors.As(err, &aerr) {
		return aerr
	}
	switch {
	case errors.Is(err, authz.ErrPublicationNotFound), errors.Is(err, authz.ErrNotFound):
		return &authorityOpError{status: http.StatusNotFound, msg: err.Error()}
	case errors.Is(err, authz.ErrInvalidInput):
		return &authorityOpError{status: http.StatusBadRequest, msg: err.Error()}
	case errors.Is(err, authz.ErrAuthorityConflict):
		return &authorityOpError{status: http.StatusConflict, msg: err.Error()}
	case errors.Is(err, authz.ErrAuthorityRevoked):
		return &authorityOpError{status: http.StatusForbidden, msg: err.Error()}
	case errors.Is(err, authz.ErrStoreFault):
		return &authorityOpError{status: http.StatusInternalServerError, msg: "internal storage error"}
	default:
		return &authorityOpError{status: http.StatusInternalServerError, msg: "internal error"}
	}
}

func (s *Server) requireOwnedPublication(tenant, keyID, routeID string) error {
	var exists int
	err := s.db.SQL().QueryRow(
		`SELECT 1 FROM mcp_publications WHERE route_id=? AND tenant_id=? AND owner_key_id=? AND revoked_at IS NULL`,
		routeID, tenant, keyID,
	).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return &authorityOpError{status: http.StatusNotFound, msg: "unknown route"}
	}
	if err != nil {
		return &authorityOpError{status: http.StatusInternalServerError, msg: "internal storage error"}
	}
	return nil
}

// commitPublicationPolicyMutation validates ownership and active key authority
// inside the mutation transaction, commits the durable publication authority
// policy (atomically pruning affected grants), runs deterministic stream
// invalidation, and emits the audit record (OCL-R15-006, OCL-R15-007).
func (s *Server) commitPublicationPolicyMutation(tenant, keyID, routeID string, pol authz.PublicationAuthorityPolicy) (*authz.PublicationAuthorityPolicy, AuthorityMutationResult, error) {
	if s.authz == nil {
		return nil, AuthorityMutationResult{}, &authorityOpError{status: http.StatusConflict, msg: "managed authz unavailable"}
	}
	auth := authz.PublicationMutationAuthority{
		TenantID:   tenant,
		RouteID:    routeID,
		OwnerKeyID: keyID,
	}
	if pol.Revision > 0 {
		rev := pol.Revision
		auth.ExpectedRev = &rev
	}
	pol.TenantID = tenant
	pol.RouteID = routeID
	saved, err := s.authz.Store().SetPublicationPolicyAuthorized(auth, pol)
	if err != nil {
		return nil, AuthorityMutationResult{}, classifyAuthorityError(err)
	}
	res := s.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
		Kind:           AuthorityMutationPublicationPolicy,
		TenantID:       saved.TenantID,
		RouteID:        saved.RouteID,
		PolicyRevision: saved.Revision,
		PrunedClients:  saved.PrunedClients,
	})
	s.db.AuditKey("agent", tenant, keyID, "", "authz-pub-policy-set", "ok",
		"route="+routeID+" purpose="+string(saved.Purpose)+" rev="+itoa(saved.Revision))
	return saved, res, nil
}

// commitGrantScopesMutation validates ownership inside the mutation
// transaction, commits the transaction-bound client grant-scope update, runs
// deterministic stream invalidation, and emits the audit record (OCL-R15-006/007).
func (s *Server) commitGrantScopesMutation(tenant, keyID, routeID, clientID string, scopes []string) (*authz.GrantScopeMutationResult, AuthorityMutationResult, error) {
	if s.authz == nil {
		return nil, AuthorityMutationResult{}, &authorityOpError{status: http.StatusConflict, msg: "managed authz unavailable"}
	}
	auth := authz.PublicationMutationAuthority{
		TenantID:   tenant,
		RouteID:    routeID,
		OwnerKeyID: keyID,
	}
	committed, err := s.authz.Store().SetGrantAllowedScopesAuthorized(auth, clientID, scopes)
	if err != nil {
		return nil, AuthorityMutationResult{}, classifyAuthorityError(err)
	}
	res := s.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
		Kind:           AuthorityMutationGrantScopes,
		TenantID:       committed.TenantID,
		RouteID:        committed.RouteID,
		ClientID:       committed.ClientID,
		PolicyRevision: committed.PolicyRevision,
	})
	s.db.AuditKey("agent", tenant, keyID, "", "authz-grant-scopes-set", "ok",
		"route="+routeID+" client="+clientID+" rev="+itoa(committed.PolicyRevision))
	return committed, res, nil
}

// commitClientRevocation atomically validates ownership and revokes the
// client's opaque refresh tokens, grant, and client identity inside ONE
// transaction, then runs deterministic stream invalidation and emits the audit
// record (OCL-R15-005, OCL-R15-006, OCL-R15-007).
func (s *Server) commitClientRevocation(tenant, keyID, routeID, clientID string) (AuthorityMutationResult, error) {
	if s.authz == nil {
		return AuthorityMutationResult{}, &authorityOpError{status: http.StatusConflict, msg: "managed authz unavailable"}
	}
	auth := authz.PublicationMutationAuthority{
		TenantID:   tenant,
		RouteID:    routeID,
		OwnerKeyID: keyID,
	}
	committed, err := s.authz.Store().RevokeClientAuthority(auth, clientID)
	if err != nil {
		return AuthorityMutationResult{}, classifyAuthorityError(err)
	}
	res := s.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
		Kind:     AuthorityMutationClientRevoke,
		TenantID: committed.TenantID,
		RouteID:  committed.RouteID,
		ClientID: committed.ClientID,
	})
	s.db.AuditKey("agent", tenant, keyID, "", "authz-revoke", "ok", "client "+clientID+" route "+routeID)
	return res, nil
}

// commitTrustPolicyRevocation validates ownership inside the revocation
// transaction, revokes matching trust policies + dependent grants, invalidates
// only affected streams, and audits (OCL-R16-007).
func (s *Server) commitTrustPolicyRevocation(tenant, keyID, routeID, idOrKind string) (int, AuthorityMutationResult, error) {
	if s.authz == nil {
		return 0, AuthorityMutationResult{}, &authorityOpError{status: http.StatusConflict, msg: "managed authz unavailable"}
	}
	auth := authz.PublicationMutationAuthority{
		TenantID:   tenant,
		RouteID:    routeID,
		OwnerKeyID: keyID,
	}
	n, err := s.authz.Store().RevokeTrustPolicyAuthorized(auth, strings.TrimSpace(idOrKind))
	if err != nil {
		return 0, AuthorityMutationResult{}, classifyAuthorityError(err)
	}
	if n == 0 {
		return 0, AuthorityMutationResult{}, &authorityOpError{status: http.StatusNotFound, msg: "unknown trust policy"}
	}
	res := s.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
		Kind:     AuthorityMutationTrustPolicy,
		TenantID: tenant,
		RouteID:  routeID,
	})
	s.db.AuditKey("agent", tenant, keyID, "", "authz-trust-revoke", "ok",
		"target "+idOrKind+" route "+routeID+" revoked="+itoa(uint64(n)))
	return n, res, nil
}

// commitVisitorPolicyMutation validates ownership inside the mutation
// transaction, persists the visitor auth policy, invalidates affected streams,
// and audits (OCL-R16-007).
func (s *Server) commitVisitorPolicyMutation(tenant, keyID, routeID string, pol authz.VisitorAuthPolicy) (*authz.VisitorAuthPolicy, AuthorityMutationResult, error) {
	if s.authz == nil {
		return nil, AuthorityMutationResult{}, &authorityOpError{status: http.StatusConflict, msg: "managed authz unavailable"}
	}
	auth := authz.PublicationMutationAuthority{
		TenantID:   tenant,
		RouteID:    routeID,
		OwnerKeyID: keyID,
	}
	pol.TenantID = tenant
	pol.RouteID = routeID
	pol.Enabled = true
	if err := s.authz.Store().SetVisitorAuthPolicyAuthorized(auth, pol); err != nil {
		return nil, AuthorityMutationResult{}, classifyAuthorityError(err)
	}
	res := s.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
		Kind:     AuthorityMutationVisitorPolicy,
		TenantID: tenant,
		RouteID:  routeID,
	})
	s.db.AuditKey("agent", tenant, keyID, "", "authz-visitor-policy-set", "ok",
		"mode="+pol.Mode+" issuer="+pol.Issuer+" route="+routeID)
	saved, rerr := s.authz.Store().GetVisitorAuthPolicy(tenant, routeID)
	if rerr != nil {
		return nil, res, &authorityOpError{
			status:               http.StatusInternalServerError,
			msg:                  "visitor policy committed and streams invalidated, but readback failed (reconciliation required)",
			committedUnconfirmed: true,
		}
	}
	return saved, res, nil
}

// commitVisitorPolicyRevocation validates ownership inside the revocation
// transaction, revokes the visitor auth policy + dependent federated grants,
// invalidates affected streams, and audits (OCL-R16-007).
func (s *Server) commitVisitorPolicyRevocation(tenant, keyID, routeID string) (int, AuthorityMutationResult, error) {
	if s.authz == nil {
		return 0, AuthorityMutationResult{}, &authorityOpError{status: http.StatusConflict, msg: "managed authz unavailable"}
	}
	auth := authz.PublicationMutationAuthority{
		TenantID:   tenant,
		RouteID:    routeID,
		OwnerKeyID: keyID,
	}
	n, err := s.authz.Store().RevokeVisitorAuthPolicyAuthorized(auth)
	if err != nil {
		return 0, AuthorityMutationResult{}, classifyAuthorityError(err)
	}
	if n == 0 {
		return 0, AuthorityMutationResult{}, &authorityOpError{status: http.StatusNotFound, msg: "no active visitor auth policy"}
	}
	res := s.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
		Kind:     AuthorityMutationVisitorPolicy,
		TenantID: tenant,
		RouteID:  routeID,
	})
	s.db.AuditKey("agent", tenant, keyID, "", "authz-visitor-policy-revoke", "ok", "route "+routeID)
	return n, res, nil
}

// PublicationDesiredStateResult records the committed outcome of enabling or
// disabling a publication through the canonical authority boundary (ARCH-008).
type PublicationDesiredStateResult struct {
	RouteID         string
	DesiredEnabled  bool
	StateGeneration int64
	BoundLeaseID    string
	SessionLive     bool
	Mutation        AuthorityMutationResult
}

// commitPublicationDesiredState atomically validates ownership and revocation
// state, updates desired_enabled with CAS on state_generation, closes any bound
// lease on disable, evicts live sessions + invalidates streams, and emits audit.
func (s *Server) commitPublicationDesiredState(tenant, keyID, routeID string, enabled bool) (*PublicationDesiredStateResult, error) {
	desiredInt := 0
	if enabled {
		desiredInt = 1
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	var boundLease sql.NullString
	var stateGen int64
	var notFound, revoked, conflict bool
	err := withTx(s.db.SQL(), func(tx *sql.Tx) error {
		var rev *string
		err := tx.QueryRow(
			`SELECT lease_id, revoked_at, state_generation FROM mcp_publications WHERE route_id=? AND tenant_id=? AND owner_key_id=?`,
			routeID, tenant, keyID,
		).Scan(&boundLease, &rev, &stateGen)
		if errors.Is(err, sql.ErrNoRows) {
			notFound = true
			return nil
		}
		if err != nil {
			return err
		}
		if rev != nil {
			revoked = true
			return nil
		}
		res, err := tx.Exec(
			`UPDATE mcp_publications SET desired_enabled=?, state_generation=state_generation+1, updated_at=?
			 WHERE route_id=? AND tenant_id=? AND owner_key_id=? AND revoked_at IS NULL AND state_generation=?`,
			desiredInt, now, routeID, tenant, keyID, stateGen,
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n != 1 {
			conflict = true
			return nil
		}
		stateGen++
		if !enabled && boundLease.Valid && boundLease.String != "" {
			if _, err := tx.Exec(
				`UPDATE leases SET status=?, expires_at=COALESCE(expires_at, ?) WHERE id=? AND tenant_id=? AND agent_key_id=? AND status=?`,
				lease.StateClosed, now, boundLease.String, tenant, keyID, lease.StateActive,
			); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, &authorityOpError{status: http.StatusInternalServerError, msg: "internal error"}
	}
	if notFound {
		return nil, &authorityOpError{status: http.StatusNotFound, msg: "unknown route"}
	}
	if revoked {
		return nil, &authorityOpError{status: http.StatusConflict, msg: "publication revoked"}
	}
	if conflict {
		return nil, &authorityOpError{status: http.StatusConflict, msg: "concurrent state update"}
	}
	var mut AuthorityMutationResult
	if !enabled {
		mut = s.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
			Kind:     AuthorityMutationPublicationDisable,
			TenantID: tenant,
			RouteID:  routeID,
		})
		if boundLease.Valid && boundLease.String != "" {
			s.evictLease(boundLease.String)
		}
	}
	action := "mcp-route-disable"
	if enabled {
		action = "mcp-route-enable"
	}
	s.db.AuditKey("agent", tenant, keyID, boundLease.String, action, "ok", "route "+routeID)
	sessionLive := false
	if boundLease.Valid && boundLease.String != "" {
		_, sessionLive = s.liveSession(boundLease.String)
	}
	return &PublicationDesiredStateResult{
		RouteID:         routeID,
		DesiredEnabled:  enabled,
		StateGeneration: stateGen,
		BoundLeaseID:    boundLease.String,
		SessionLive:     sessionLive,
		Mutation:        mut,
	}, nil
}

// commitPublicationDelete atomically deletes an owned publication and retires
// all associated grants, trust policies, and visitor policies inside ONE
// transaction, then runs deterministic stream invalidation (ARCH-008).
func (s *Server) commitPublicationDelete(tenant, keyID, routeID string) (bool, int, AuthorityMutationResult, error) {
	var retired int64
	now := time.Now().UTC().Format(time.RFC3339Nano)
	err := withTx(s.db.SQL(), func(tx *sql.Tx) error {
		res, err := tx.Exec(
			`DELETE FROM mcp_publications WHERE route_id=? AND tenant_id=? AND owner_key_id=?`,
			routeID, tenant, keyID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return errNoPublication
		}
		if s.authz == nil {
			return nil
		}
		ures, err := tx.Exec(
			`UPDATE authz_grants SET status='revoked', updated_at=?
			 WHERE tenant_id=? AND route_id=? AND status<>'revoked'`,
			now, tenant, routeID)
		if err != nil {
			return err
		}
		retired, _ = ures.RowsAffected()
		if _, err := tx.Exec(
			`UPDATE authz_trust_policies SET enabled=0, revoked_at=?
			 WHERE tenant_id=? AND route_id=? AND (revoked_at IS NULL OR enabled<>0)`,
			now, tenant, routeID); err != nil {
			return err
		}
		if _, err := tx.Exec(
			`UPDATE authz_visitor_policies SET enabled=0, revoked_at=?, updated_at=?
			 WHERE tenant_id=? AND route_id=? AND (revoked_at IS NULL OR enabled<>0)`,
			now, now, tenant, routeID); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		if err == errNoPublication {
			return false, 0, AuthorityMutationResult{}, nil
		}
		return false, 0, AuthorityMutationResult{}, err
	}
	mut := s.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
		Kind:     AuthorityMutationPublicationDelete,
		TenantID: tenant,
		RouteID:  routeID,
	})
	return true, int(retired), mut, nil
}

func writeAuthorityOpError(w http.ResponseWriter, err error) {
	if aerr, ok := err.(*authorityOpError); ok {
		http.Error(w, aerr.msg, aerr.status)
		return
	}
	http.Error(w, fmt.Sprintf("internal error: %v", err), http.StatusInternalServerError)
}
