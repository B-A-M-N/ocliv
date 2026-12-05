package relay

import (
	"errors"
	"net/http"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
)

func (s *Server) serveKeyPublicationEnrollmentCreate(w http.ResponseWriter, r *http.Request, tenant, keyID, routeID string) {
	if s.authz == nil {
		http.Error(w, "managed authz unavailable", http.StatusConflict)
		return
	}
	var req struct {
		Label         string   `json:"label"`
		TTLSeconds    int      `json:"ttl_seconds"`
		AllowedScopes []string `json:"allowed_scopes"`
	}
	if r.Body != nil {
		if err := decodeBoundedJSONStrictLimit(r.Body, &req, 16*1024, true); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
	}
	ttl, terr := authz.NormalizeEnrollmentTTL(req.TTLSeconds)
	if terr != nil {
		http.Error(w, terr.Error(), http.StatusBadRequest)
		return
	}
	label, lerr := authz.ValidateEnrollmentLabel(req.Label)
	if lerr != nil {
		http.Error(w, lerr.Error(), http.StatusBadRequest)
		return
	}
	scopes, serr := authz.NormalizeEnrollmentScopes(req.AllowedScopes)
	if serr != nil {
		http.Error(w, serr.Error(), http.StatusBadRequest)
		return
	}
	id, rawCap, capHash, err := authz.MintEnrollmentCapability()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	enr := authz.Enrollment{
		ID:            id,
		CapHash:       capHash,
		TenantID:      tenant,
		RouteID:       routeID,
		OwnerKeyID:    keyID,
		Label:         label,
		AllowedScopes: scopes,
		State:         authz.EnrollmentStateOpen,
		CreatedAt:     now,
		ExpiresAt:     now.Add(ttl),
	}
	auth := authz.PublicationMutationAuthority{
		TenantID:   tenant,
		RouteID:    routeID,
		OwnerKeyID: keyID,
	}
	if err := s.authz.Store().CreateEnrollmentAuthorized(auth, enr); err != nil {
		writeEnrollmentError(w, err)
		return
	}
	// Audit ONLY the non-secret enrollment ID (never the raw capability token).
	s.db.AuditKey("agent", tenant, keyID, "", "authz-enrollment-create", "ok", "enrollment "+id+" route "+routeID)
	permURL := routeURLFor(s.mcpHost, s.mcpPort, routeID)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusCreated, map[string]any{
		"enrollment_id":     id,
		"route_id":          routeID,
		"tenant_id":         tenant,
		"label":             enr.Label,
		"allowed_scopes":    enr.AllowedScopes,
		"enrollment_url":    permURL + "/e/" + rawCap,
		"permanent_mcp_url": permURL,
		"expires_at":        enr.ExpiresAt.Format(time.RFC3339),
	})
}

func (s *Server) serveKeyPublicationEnrollmentList(w http.ResponseWriter, tenant, keyID, routeID string) {
	if s.authz == nil {
		http.Error(w, "managed authz unavailable", http.StatusConflict)
		return
	}
	var exists int
	if err := s.db.SQL().QueryRow(
		`SELECT 1 FROM mcp_publications WHERE route_id=? AND tenant_id=? AND owner_key_id=? AND revoked_at IS NULL`,
		routeID, tenant, keyID,
	).Scan(&exists); err != nil {
		http.Error(w, "unknown route", http.StatusNotFound)
		return
	}
	list, err := s.authz.Store().ListEnrollments(tenant, routeID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if list == nil {
		list = []authz.Enrollment{}
	}
	// OCL-R29-009: the relay projects the authoritative durable
	// authorization state per enrollment from the live client/grant rows.
	// The CLI renders this projection instead of calling
	// ProjectAuthorizationState with nil authority (which cannot distinguish
	// verified authorization from missing evidence).
	now := time.Now().UTC()
	authzStates := make(map[string]string, len(list))
	for _, e := range list {
		var client *authz.Client
		var grant *authz.Grant
		if e.ClaimedClientID != "" {
			if c, cerr := s.authz.Store().GetClient(e.ClaimedClientID); cerr == nil {
				client = c
			}
			if g, gerr := s.authz.Store().GetGrant(e.ClaimedClientID, tenant, routeID); gerr == nil {
				grant = g
			}
		}
		var policy *authz.PublicationAuthorityPolicy
		if p, err := s.authz.Store().GetPublicationPolicy(tenant, routeID); err == nil {
			policy = p
		}
		state := authz.ProjectAuthorizationState(e, now, client, grant, policy)
		if state == authz.AuthzStateAuthorized {
			if err := authz.ValidateLivePrincipalWithScopes(s.authz.Store(), e.ClaimedClientID, tenant, routeID, "", "mcp:tools"); err != nil {
				state = authz.AuthzStateUnverified
			}
		}
		authzStates[e.ID] = state
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"route_id":             routeID,
		"tenant_id":            tenant,
		"enrollments":          list,
		"authorization_states": authzStates,
	})
}

func (s *Server) serveKeyPublicationEnrollmentRevoke(w http.ResponseWriter, tenant, keyID, routeID, enrollmentID string) {
	if s.authz == nil {
		http.Error(w, "managed authz unavailable", http.StatusConflict)
		return
	}
	auth := authz.PublicationMutationAuthority{
		TenantID:   tenant,
		RouteID:    routeID,
		OwnerKeyID: keyID,
	}
	res, err := s.authz.Store().RevokeEnrollmentAuthorized(auth, enrollmentID, time.Now().UTC())
	if err != nil {
		writeEnrollmentError(w, err)
		return
	}
	if res != nil && res.ClientID != "" {
		s.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
			Kind:     AuthorityMutationClientRevoke,
			TenantID: tenant,
			RouteID:  routeID,
			ClientID: res.ClientID,
		})
	}
	s.db.AuditKey("agent", tenant, keyID, "", "authz-enrollment-revoke", "ok", "enrollment "+enrollmentID+" route "+routeID)
	writeJSON(w, http.StatusOK, map[string]any{
		"enrollment_id":     enrollmentID,
		"route_id":          routeID,
		"tenant_id":         tenant,
		"revoked_client_id": res.ClientID,
		"status":            "revoked",
	})
}

// serveKeyPublicationEnrollmentReauthorize performs owner-authenticated
// recovery for an expired, interrupted, or lost connection: it revokes the
// prior enrollment and any bound client credentials, then mints a fresh
// short-lived single-use enrollment capability carrying the same label and
// scope ceiling (bounded by live publication policy).
func (s *Server) serveKeyPublicationEnrollmentReauthorize(w http.ResponseWriter, r *http.Request, tenant, keyID, routeID, oldEnrollmentID string) {
	if s.authz == nil {
		http.Error(w, "managed authz unavailable", http.StatusConflict)
		return
	}
	var req struct {
		TTLSeconds int `json:"ttl_seconds"`
	}
	if r.Body != nil {
		if err := decodeBoundedJSONStrictLimit(r.Body, &req, 4*1024, true); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
	}
	oldEnr, err := s.authz.Store().GetEnrollmentByID(oldEnrollmentID, tenant, routeID)
	if err != nil {
		writeEnrollmentError(w, err)
		return
	}
	ttl, terr := authz.NormalizeEnrollmentTTL(req.TTLSeconds)
	if terr != nil {
		http.Error(w, terr.Error(), http.StatusBadRequest)
		return
	}
	id, rawCap, capHash, err := authz.MintEnrollmentCapability()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	scopes, serr := authz.NormalizeEnrollmentScopes(oldEnr.AllowedScopes)
	if serr != nil {
		http.Error(w, "invalid stored enrollment scopes", http.StatusConflict)
		return
	}
	label, lerr := authz.ValidateEnrollmentLabel(oldEnr.Label)
	if lerr != nil {
		http.Error(w, "invalid stored enrollment label", http.StatusConflict)
		return
	}
	auth := authz.PublicationMutationAuthority{
		TenantID:   tenant,
		RouteID:    routeID,
		OwnerKeyID: keyID,
	}
	now := time.Now().UTC()
	newEnr := authz.Enrollment{
		ID:            id,
		CapHash:       capHash,
		TenantID:      tenant,
		RouteID:       routeID,
		OwnerKeyID:    keyID,
		Label:         label,
		AllowedScopes: scopes,
		State:         authz.EnrollmentStateOpen,
		CreatedAt:     now,
		ExpiresAt:     now.Add(ttl),
	}
	// Atomic replacement (OCL-CLOSE-002): previous enrollment revocation and
	// replacement insertion commit together. A replacement failure rolls back
	// the revocation, so the old connection survives a failed recovery.
	res, rerr := s.authz.Store().ReauthorizeEnrollmentAuthorized(auth, oldEnrollmentID, newEnr, now)
	if rerr != nil {
		writeEnrollmentError(w, rerr)
		return
	}
	if res != nil && res.ClientID != "" {
		s.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
			Kind:     AuthorityMutationClientRevoke,
			TenantID: tenant,
			RouteID:  routeID,
			ClientID: res.ClientID,
		})
	}
	s.db.AuditKey("agent", tenant, keyID, "", "authz-enrollment-reauthorize", "ok", "replaced "+oldEnrollmentID+" with "+id+" route "+routeID)
	permURL := routeURLFor(s.mcpHost, s.mcpPort, routeID)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusCreated, map[string]any{
		"enrollment_id":          id,
		"replaced_enrollment_id": oldEnrollmentID,
		"route_id":               routeID,
		"tenant_id":              tenant,
		"label":                  newEnr.Label,
		"allowed_scopes":         newEnr.AllowedScopes,
		"enrollment_url":         permURL + "/e/" + rawCap,
		"permanent_mcp_url":      permURL,
		"expires_at":             newEnr.ExpiresAt.Format(time.RFC3339),
	})
}

// writeEnrollmentError keeps the management contract consistent without
// exposing storage error details to callers.
func writeEnrollmentError(w http.ResponseWriter, err error) {
	status, message := http.StatusInternalServerError, "internal error"
	switch {
	case errors.Is(err, authz.ErrInvalidInput):
		status, message = http.StatusBadRequest, "invalid enrollment request"
	case errors.Is(err, authz.ErrAuthorityRevoked):
		status, message = http.StatusForbidden, "authority revoked"
	case errors.Is(err, authz.ErrPublicationNotFound), errors.Is(err, authz.ErrEnrollmentNotFound):
		status, message = http.StatusNotFound, "unknown enrollment or route"
	case errors.Is(err, authz.ErrEnrollmentRevoked), errors.Is(err, authz.ErrEnrollmentConsumed), errors.Is(err, authz.ErrFederatedPolicyRequired), errors.Is(err, authz.ErrAuthorityConflict):
		status, message = http.StatusConflict, "enrollment conflict"
	case errors.Is(err, authz.ErrEnrollmentQuota):
		status, message = http.StatusTooManyRequests, "enrollment quota exceeded"
	}
	http.Error(w, message, status)
}
