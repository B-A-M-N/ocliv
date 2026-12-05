package relay

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
)

// Owner-authenticated agent credential management (OCL-AGENT-007), mounted
// beneath the existing publication management route:
//
//	POST   /v1/agent/mcp-routes/{route}/authz/agent-credentials            issue
//	GET    /v1/agent/mcp-routes/{route}/authz/agent-credentials            list
//	GET    /v1/agent/mcp-routes/{route}/authz/agent-credentials/{id}       status
//	POST   /v1/agent/mcp-routes/{route}/authz/agent-credentials/{id}/rotate
//	DELETE /v1/agent/mcp-routes/{route}/authz/agent-credentials/{id}       revoke
//
// All mutations ride the existing signed publisher management channel and its
// mgmt_body_sig_v2 requirements. The raw key is returned ONLY from issuance
// and rotation, with no-store caching; there is never a reveal or recovery
// endpoint for stored credentials. An agent credential can never substitute
// for publisher management authority: these endpoints authenticate through
// agentKeyAuth (publisher key signature), not bearer admission.
//
// Responses never include the secret hash, digest, or Authorization header.

const maxAgentCredentialBody = 16 * 1024

// ErrInvalidAgentCredentialBody marks a request body that fails strict JSON
// validation (malformed, non-object, duplicate/unknown fields, trailing
// data, or oversized).
var errInvalidAgentCredentialBody = errors.New("invalid json body")

// decodeBoundedJSONStrict decodes exactly one JSON object into v from a
// bounded body (OCL-R28-001):
//   - rejects non-object input, including `null` and arrays;
//   - rejects duplicate top-level keys, including case-variant duplicates
//     (encoding/json alone resolves them last-wins / case-insensitively);
//   - rejects unknown fields (the typed target uses DisallowUnknownFields);
//   - rejects trailing data after the object;
//   - rejects oversized bodies by reading max+1 bytes and refusing overflow.
//
// The mgmt_body_sig_v2 signature is computed over the raw bytes either way;
// this hardens field semantics before any authority mutation.
func decodeBoundedJSONStrict(body io.Reader, v any) error {
	return decodeBoundedJSONStrictLimit(body, v, maxAgentCredentialBody, false)
}

func decodeBoundedJSONStrictLimit(body io.Reader, v any, limit int64, allowEmpty bool) error {
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > limit {
		return errInvalidAgentCredentialBody
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		if allowEmpty {
			return nil
		}
		return errInvalidAgentCredentialBody
	}
	// Strict typed decode: unknown fields rejected.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errInvalidAgentCredentialBody
	}
	// Token walk: object shape, exact duplicate and case-variant duplicate
	// top-level keys, closing delimiter, trailing data.
	tokDec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := tokDec.Token()
	if err != nil {
		return errInvalidAgentCredentialBody
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errInvalidAgentCredentialBody
	}
	seen := map[string]bool{}
	for tokDec.More() {
		keyTok, err := tokDec.Token()
		if err != nil {
			return errInvalidAgentCredentialBody
		}
		key, _ := keyTok.(string)
		lower := strings.ToLower(key)
		if seen[lower] {
			return errInvalidAgentCredentialBody
		}
		seen[lower] = true
		var val json.RawMessage
		if err := tokDec.Decode(&val); err != nil {
			return errInvalidAgentCredentialBody
		}
	}
	// Consume and validate the closing object delimiter before checking EOF.
	end, err := tokDec.Token()
	if err != nil {
		return errInvalidAgentCredentialBody
	}
	if delim, ok := end.(json.Delim); !ok || delim != '}' {
		return errInvalidAgentCredentialBody
	}
	var extra json.RawMessage
	if err := tokDec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errInvalidAgentCredentialBody
	}
	return nil
}

func (s *Server) writeAgentCredentialJSON(w http.ResponseWriter, status int, body map[string]any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, status, body)
}

// serveKeyPublicationAgentCredentialCreate issues a new agent credential.
func (s *Server) serveKeyPublicationAgentCredentialCreate(w http.ResponseWriter, r *http.Request, tenant, keyID, routeID string) {
	if s.authz == nil {
		http.Error(w, "managed authz unavailable", http.StatusConflict)
		return
	}
	var req authz.AgentCredentialCreateRequest
	if r.Body != nil {
		// Reject duplicate keys, trailing data, and oversized payloads.
		if err := decodeBoundedJSONStrict(r.Body, &req); err != nil {
			http.Error(w, "invalid json body", http.StatusBadRequest)
			return
		}
	}
	label, lerr := authz.ValidateEnrollmentLabel(req.Label)
	if lerr != nil {
		http.Error(w, lerr.Error(), http.StatusBadRequest)
		return
	}
	// Shared lifetime contract (OCL-R29-004): one validator for seconds and
	// days; days are bounded before conversion so the multiplication can
	// neither overflow nor fall below the minimum. Conflicting lifetime
	// fields are rejected rather than silently prioritized.
	if req.TTLSeconds != nil && req.ExpiresInDays != nil {
		http.Error(w, "ttl_seconds and expires_in_days are conflicting options; use one", http.StatusBadRequest)
		return
	}
	var ttlPtr *int64
	if req.TTLSeconds != nil {
		// An explicitly supplied ttl_seconds is validated as-is (OCL-R28-016):
		// negative, zero, or sub-minute values are rejected rather than
		// silently falling through to the default.
		ttlPtr = req.TTLSeconds
	} else if req.ExpiresInDays != nil {
		if _, derr := authz.ValidateAgentCredentialExpiresInDays(req.ExpiresInDays); derr != nil {
			http.Error(w, derr.Error(), http.StatusBadRequest)
			return
		}
		sec := *req.ExpiresInDays * 24 * 3600
		ttlPtr = &sec
	}
	// Shared 60-second floor / 365-day ceiling (OCL-R28-016), so every
	// surface enforces one lifetime contract.
	ttl, terr := authz.ValidateAgentCredentialTTLSeconds(ttlPtr)
	if terr != nil {
		http.Error(w, terr.Error(), http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	credID, rawKey, secretHash, err := authz.MintAgentCredential()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	clientID, err := authz.MintClientID()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	auth := authz.PublicationMutationAuthority{TenantID: tenant, RouteID: routeID, OwnerKeyID: keyID}
	created, cerr := s.authz.Store().CreateAgentCredentialAuthorized(auth, authz.AgentCredentialIssuance{
		Credential: authz.AgentCredential{
			ID:         credID,
			SecretHash: secretHash,
			Label:      label,
			ExpiresAt:  now.Add(ttl),
		},
		Client: authz.Client{
			ID:         clientID,
			Name:       "agent:" + label,
			Tenant:     tenant,
			Route:      routeID,
			ClientMode: authz.ClientModeAgent,
		},
	}, now)
	if cerr != nil {
		s.writeAgentCredentialError(w, cerr)
		return
	}
	// Audit ONLY the non-secret credential ID (never the raw key or digest).
	s.db.AuditKey("agent", tenant, keyID, clientID, "authz-agent-credential-create", "ok",
		"credential "+credID+" route "+routeID)
	permURL := routeURLFor(s.mcpHost, s.mcpPort, routeID) // already includes /mcp (OCL-R28-002)
	s.writeAgentCredentialJSON(w, http.StatusCreated, map[string]any{
		"credential": created,
		"api_key":    rawKey, // one-time display; never retrievable again
		"mcp_url":    permURL,
		"client_id":  clientID,
		"mcp_client_config": map[string]any{
			"mcpServers": map[string]any{
				strings.TrimSpace(labelLabel(label, routeID)): map[string]any{
					"type": "http",
					"url":  permURL,
					"headers": map[string]any{
						"Authorization": "Bearer ${OCLIV_API_KEY}",
					},
				},
			},
		},
	})
}

func labelLabel(label, routeID string) string {
	if strings.TrimSpace(label) != "" {
		return strings.TrimSpace(label)
	}
	return routeID
}

// effectiveAgentCredentialStatus computes the authoritative effective status
// of one credential from durable state (OCL-R28-017, unified per
// OCL-R29-008): the projection delegates to the canonical agent
// authorization evaluator (authz.EvaluateAgentCredentialStatus), which
// enforces exactly the admission predicate — client mode/binding, grant
// provenance, effective scope ceiling, visitor/trust policies — and maps
// every retrieval fault to "unknown" rather than "active". It never
// consults publisher online state (service availability is a separate
// signal).
func (s *Server) effectiveAgentCredentialStatus(tenant, routeID string, cred *authz.AgentCredential, now time.Time) string {
	return string(authz.EvaluateAgentCredentialStatus(s.authz.Store(), cred, tenant, routeID, now))
}

// serveKeyPublicationAgentCredentialList lists credentials for a route.
func (s *Server) serveKeyPublicationAgentCredentialList(w http.ResponseWriter, tenant, keyID, routeID string) {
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
	list, err := s.authz.Store().ListAgentCredentials(tenant, routeID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if list == nil {
		list = []authz.AgentCredential{}
	}
	now := time.Now().UTC()
	statuses := make(map[string]string, len(list))
	for i := range list {
		statuses[list[i].ID] = s.effectiveAgentCredentialStatus(tenant, routeID, &list[i], now)
	}
	s.writeAgentCredentialJSON(w, http.StatusOK, map[string]any{
		"route_id":          routeID,
		"tenant_id":         tenant,
		"agent_credentials": list,
		"effective_status":  statuses,
	})
}

// serveKeyPublicationAgentCredentialStatus inspects one credential.
func (s *Server) serveKeyPublicationAgentCredentialStatus(w http.ResponseWriter, tenant, keyID, routeID, credentialID string) {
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
	cred, err := s.authz.Store().GetAgentCredential(credentialID, tenant, routeID)
	if err != nil {
		http.Error(w, "unknown credential", http.StatusNotFound)
		return
	}
	effective := s.effectiveAgentCredentialStatus(tenant, routeID, cred, time.Now().UTC())
	s.writeAgentCredentialJSON(w, http.StatusOK, map[string]any{
		"credential":       cred,
		"effective_status": effective,
	})
}

// serveKeyPublicationAgentCredentialRotate replaces one credential: the
// previous key is revoked and a fresh key inserted atomically; streams
// authenticated by the PREVIOUS credential are terminated after commit.
func (s *Server) serveKeyPublicationAgentCredentialRotate(w http.ResponseWriter, r *http.Request, tenant, keyID, routeID, credentialID string) {
	if s.authz == nil {
		http.Error(w, "managed authz unavailable", http.StatusConflict)
		return
	}
	var req authz.AgentCredentialRotateRequest
	if r.Body != nil && r.Body != http.NoBody {
		if err := decodeBoundedJSONStrict(r.Body, &req); err != nil {
			http.Error(w, "invalid json body", http.StatusBadRequest)
			return
		}
	}
	// An explicitly supplied ttl_seconds is validated as-is (OCL-R28-016).
	ttl, terr := authz.ValidateAgentCredentialTTLSeconds(req.TTLSeconds)
	if terr != nil {
		http.Error(w, terr.Error(), http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	replID, rawKey, secretHash, err := authz.MintAgentCredential()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	auth := authz.PublicationMutationAuthority{TenantID: tenant, RouteID: routeID, OwnerKeyID: keyID}
	res, rerr := s.authz.Store().RotateAgentCredentialAuthorized(auth, credentialID, authz.AgentCredential{
		ID:         replID,
		SecretHash: secretHash,
		ExpiresAt:  now.Add(ttl),
	}, now)
	if rerr != nil {
		s.writeAgentCredentialError(w, rerr)
		return
	}
	s.db.AuditKey("agent", tenant, keyID, res.PreviousClientID, "authz-agent-credential-rotate", "ok",
		"rotated "+credentialID+" -> "+replID+" route "+routeID)
	// Invalidation AFTER commit (OCL-AGENT-005): only streams authenticated
	// by the previous credential die; unrelated agents stay connected.
	s.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
		Kind:         AuthorityMutationAgentCredential,
		TenantID:     tenant,
		RouteID:      routeID,
		CredentialID: credentialID,
	})
	permURL := routeURLFor(s.mcpHost, s.mcpPort, routeID) // already includes /mcp (OCL-R28-002)
	s.writeAgentCredentialJSON(w, http.StatusCreated, map[string]any{
		"rotated_credential_id": credentialID,
		"credential":            res.Replacement,
		"api_key":               rawKey, // one-time display
		"mcp_url":               permURL,
	})
}

// serveKeyPublicationAgentCredentialRevoke immediately revokes one credential.
func (s *Server) serveKeyPublicationAgentCredentialRevoke(w http.ResponseWriter, tenant, keyID, routeID, credentialID string) {
	if s.authz == nil {
		http.Error(w, "managed authz unavailable", http.StatusConflict)
		return
	}
	auth := authz.PublicationMutationAuthority{TenantID: tenant, RouteID: routeID, OwnerKeyID: keyID}
	res, rerr := s.authz.Store().RevokeAgentCredentialAuthorized(auth, credentialID, time.Now().UTC())
	if rerr != nil {
		s.writeAgentCredentialError(w, rerr)
		return
	}
	s.db.AuditKey("agent", tenant, keyID, res.PreviousClientID, "authz-agent-credential-revoke", "ok",
		"credential "+credentialID+" route "+routeID)
	if res.PreviousClientID != "" {
		s.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
			Kind:         AuthorityMutationAgentCredential,
			TenantID:     tenant,
			RouteID:      routeID,
			ClientID:     res.PreviousClientID,
			CredentialID: credentialID,
		})
	}
	s.writeAgentCredentialJSON(w, http.StatusOK, map[string]any{
		"credential_id": credentialID,
		"route_id":      routeID,
		"tenant_id":     tenant,
		// Per-credential revocation deliberately PRESERVES the client
		// identity (OCL-R28-005), so the field is client_id, not
		// revoked_client.
		"client_id": res.PreviousClientID,
		"status":    "revoked",
	})
}

func (s *Server) writeAgentCredentialError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, authz.ErrPublicationNotFound):
		http.Error(w, "unknown route", http.StatusNotFound)
	case errors.Is(err, authz.ErrAgentCredentialNotFound):
		http.Error(w, "unknown credential", http.StatusNotFound)
	case errors.Is(err, authz.ErrAuthorityRevoked):
		http.Error(w, err.Error(), http.StatusForbidden)
	case errors.Is(err, authz.ErrAgentCredentialQuota),
		errors.Is(err, authz.ErrFederatedPolicyRequired),
		errors.Is(err, authz.ErrInvalidInput):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}
