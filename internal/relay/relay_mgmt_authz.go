package relay

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
)

func (s *Server) serveKeyPublicationAuthzClients(w http.ResponseWriter, tenant, keyID, routeID string) {
	var exists int
	if err := s.db.SQL().QueryRow(
		`SELECT 1 FROM mcp_publications WHERE route_id=? AND tenant_id=? AND owner_key_id=?`,
		routeID, tenant, keyID,
	).Scan(&exists); err != nil {
		http.Error(w, "unknown route", http.StatusNotFound)
		return
	}
	type authorizedClientView struct {
		ClientID      string   `json:"client_id"`
		ClientName    string   `json:"client_name"`
		AuthMethod    string   `json:"auth_method"`
		Status        string   `json:"status"`
		PublicationID string   `json:"publication_id"`
		RedirectURIs  []string `json:"redirect_uris"`
		AuthorizedAt  string   `json:"authorized_at"`
		UpdatedAt     string   `json:"updated_at"`
		RevokedAt     *string  `json:"revoked_at,omitempty"`
		TrustPolicyID string   `json:"trust_policy_id,omitempty"`
		OwnerIssuer   string   `json:"owner_issuer,omitempty"`
		OwnerSubject  string   `json:"owner_subject,omitempty"`
	}
	clients := []authorizedClientView{}
	if s.authz != nil {
		rows, err := s.db.SQL().Query(
			`SELECT c.id, COALESCE(c.name, ''), COALESCE(c.redirect_uris, '[]'),
			        COALESCE(g.status, 'pending'), COALESCE(g.auth_method, ''),
			        COALESCE(g.created_at, c.created_at), COALESCE(g.updated_at, c.created_at),
			        c.revoked_at, COALESCE(g.trust_policy_id, ''),
			        COALESCE(g.owner_issuer, ''), COALESCE(g.owner_subject, '')
			 FROM authz_clients c
			 LEFT JOIN authz_grants g ON g.client_id=c.id AND g.tenant_id=c.tenant_id AND g.route_id=c.route_id
			 WHERE c.tenant_id=? AND c.route_id=?
			 ORDER BY COALESCE(g.updated_at, c.created_at) DESC`,
			tenant, routeID,
		)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		for rows.Next() {
			var v authorizedClientView
			var redirectsJSON string
			var revokedAt sql.NullString
			if err := rows.Scan(
				&v.ClientID, &v.ClientName, &redirectsJSON,
				&v.Status, &v.AuthMethod,
				&v.AuthorizedAt, &v.UpdatedAt,
				&revokedAt, &v.TrustPolicyID,
				&v.OwnerIssuer, &v.OwnerSubject,
			); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			v.PublicationID = routeID
			if revokedAt.Valid {
				s := revokedAt.String
				v.RevokedAt = &s
				v.Status = "revoked"
			}
			if v.AuthMethod == "" {
				v.AuthMethod = "native"
			}
			_ = json.Unmarshal([]byte(redirectsJSON), &v.RedirectURIs)
			if v.RedirectURIs == nil {
				v.RedirectURIs = []string{}
			}
			clients = append(clients, v)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"publication_id": routeID,
		"clients":        clients,
	})
}

func (s *Server) serveKeyPublicationAuthzPending(w http.ResponseWriter, tenant, keyID, routeID string) {
	var exists int
	if err := s.db.SQL().QueryRow(
		`SELECT 1 FROM mcp_publications WHERE route_id=? AND tenant_id=? AND owner_key_id=? AND revoked_at IS NULL`,
		routeID, tenant, keyID,
	).Scan(&exists); err != nil {
		http.Error(w, "unknown route", http.StatusNotFound)
		return
	}
	type pendingClient struct {
		ClientID     string `json:"client_id"`
		Name         string `json:"name"`
		RedirectURIs string `json:"redirect_uris"`
		Status       string `json:"status"`
		CreatedAt    string `json:"created_at"`
	}
	out := []pendingClient{}
	if s.authz != nil {
		rows, err := s.db.SQL().Query(
			`SELECT c.id, c.name, c.redirect_uris, COALESCE(g.status, 'pending'), c.created_at
			 FROM authz_clients c
			 LEFT JOIN authz_grants g ON g.client_id=c.id AND g.tenant_id=c.tenant_id AND g.route_id=c.route_id
			 WHERE c.tenant_id=? AND c.route_id=? AND c.revoked_at IS NULL
			   AND (g.status IS NULL OR g.status='pending')
			 ORDER BY c.created_at DESC`,
			tenant, routeID,
		)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		for rows.Next() {
			var p pendingClient
			if err := rows.Scan(&p.ClientID, &p.Name, &p.RedirectURIs, &p.Status, &p.CreatedAt); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			out = append(out, p)
		}
	}
	type pendingConsentView struct {
		Challenge   string    `json:"challenge"`
		ClientID    string    `json:"client_id"`
		ClientName  string    `json:"client_name,omitempty"`
		RedirectURI string    `json:"redirect_uri"`
		Scope       string    `json:"scope,omitempty"`
		ExpiresAt   time.Time `json:"expires_at"`
	}
	pendingTx := []pendingConsentView{}
	if s.authz != nil {
		list, lerr := s.authz.Store().ListPendingConsents(tenant, routeID)
		if lerr != nil {
			s.db.AuditKey("agent", tenant, keyID, "", "authz-pending", "error", "list pending consents failed: "+lerr.Error())
			http.Error(w, "failed to load pending authorization transactions", http.StatusInternalServerError)
			return
		}
		for _, c := range list {
			pendingTx = append(pendingTx, pendingConsentView{
				Challenge:   c.Challenge,
				ClientID:    c.ClientID,
				ClientName:  c.ClientName,
				RedirectURI: c.RedirectURI,
				Scope:       c.Scope,
				ExpiresAt:   c.ExpiresAt,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"route_id":             routeID,
		"tenant_id":            tenant,
		"pending":              out,
		"pending_transactions": pendingTx,
	})
}

func redactChallengeForLog(ch string) string {
	if len(ch) <= 8 {
		return "[redacted]"
	}
	return ch[:4] + "…" + ch[len(ch)-4:]
}

func (s *Server) serveKeyPublicationAuthzConsentDecide(w http.ResponseWriter, tenant, keyID, routeID, challenge string, approve bool) {
	if s.authz == nil {
		http.Error(w, "managed authz unavailable", http.StatusConflict)
		return
	}
	// OCL-PAIR-007: Verify live publication ownership INSIDE the consent-decision
	// mutation transaction via PublicationMutationAuthority.
	cons, err := s.authz.Store().DecideConsentTransactionAuthorized(
		authz.PublicationMutationAuthority{
			TenantID:   tenant,
			RouteID:    routeID,
			OwnerKeyID: keyID,
		},
		challenge, keyID, approve,
	)
	if err != nil {
		if errors.Is(err, authz.ErrPublicationNotFound) || errors.Is(err, authz.ErrAuthorityRevoked) {
			http.Error(w, "unknown route", http.StatusNotFound)
			return
		}
		if errors.Is(err, authz.ErrFederatedPolicyRequired) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	action := "authz-consent-deny"
	if approve {
		action = "authz-consent-approve"
	}
	s.db.AuditKey("agent", tenant, keyID, "", action, "ok", "tx "+redactChallengeForLog(challenge)+" client "+cons.ClientID+" route "+routeID)
	writeJSON(w, http.StatusOK, map[string]any{
		"route_id":    routeID,
		"tenant_id":   tenant,
		"challenge":   cons.Challenge,
		"client_id":   cons.ClientID,
		"client_name": cons.ClientName,
		"decision":    cons.Decision,
		"status":      cons.Decision,
	})
}

func (s *Server) serveKeyPublicationAuthzApprove(w http.ResponseWriter, r *http.Request, tenant, keyID, routeID, clientID string, directPath bool) {
	if s.authz == nil {
		http.Error(w, "managed authz unavailable", http.StatusConflict)
		return
	}
	direct := directPath
	var exists int
	if err := s.db.SQL().QueryRow(
		`SELECT 1 FROM mcp_publications WHERE route_id=? AND tenant_id=? AND owner_key_id=? AND revoked_at IS NULL`,
		routeID, tenant, keyID,
	).Scan(&exists); err != nil {
		http.Error(w, "unknown route", http.StatusNotFound)
		return
	}
	c, err := s.authz.Store().GetClient(clientID)
	if err != nil || c == nil || c.RevokedAt != nil || c.Tenant != tenant {
		http.Error(w, "unknown client", http.StatusNotFound)
		return
	}
	if c.Route != routeID {
		if !direct {
			http.Error(w, "unknown client", http.StatusNotFound)
			return
		}
		var originOwner string
		if err := s.db.SQL().QueryRow(
			`SELECT owner_key_id FROM mcp_publications WHERE route_id=? AND tenant_id=?`,
			c.Route, tenant,
		).Scan(&originOwner); err != nil || originOwner != keyID {
			http.Error(w, "unknown client", http.StatusNotFound)
			return
		}
	}
	if direct {
		if err := s.authz.Store().ApproveGrantDirect(clientID, tenant, routeID); err != nil {
			if errors.Is(err, authz.ErrFederatedPolicyRequired) {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		s.db.AuditKey("agent", tenant, keyID, "", "authz-approve", "ok", "direct client "+clientID+" route "+routeID)
		writeJSON(w, http.StatusOK, map[string]any{
			"route_id":  routeID,
			"tenant_id": tenant,
			"client_id": clientID,
			"direct":    true,
			"status":    "approved",
		})
		return
	}
	secret, err := authz.MintPairingSecret()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := s.authz.Store().ApproveGrantWithPairingSecret(clientID, tenant, routeID, secret, authz.DefaultPairingTTL); err != nil {
		if errors.Is(err, authz.ErrFederatedPolicyRequired) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.db.AuditKey("agent", tenant, keyID, "", "authz-approve", "ok", "client "+clientID+" route "+routeID)
	writeJSON(w, http.StatusOK, map[string]any{
		"route_id":       routeID,
		"tenant_id":      tenant,
		"client_id":      clientID,
		"pairing_secret": secret,
		"status":         "approved",
	})
}

func (s *Server) serveKeyPublicationAuthzRegister(w http.ResponseWriter, r *http.Request, tenant, keyID, routeID string) {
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
	var req struct {
		Name          string   `json:"name"`
		RedirectURIs  []string `json:"redirect_uris"`
		RefreshPolicy string   `json:"refresh_policy"`
		Approve       bool     `json:"approve"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if len(req.RedirectURIs) == 0 {
		http.Error(w, "redirect_uris required", http.StatusBadRequest)
		return
	}
	for _, uri := range req.RedirectURIs {
		if err := authz.ValidateRedirectURI(uri, req.RedirectURIs); err != nil {
			http.Error(w, "invalid redirect_uri: "+err.Error(), http.StatusBadRequest)
			return
		}
	}
	if req.RefreshPolicy != "" && req.RefreshPolicy != "google_confidential" {
		http.Error(w, "invalid refresh_policy", http.StatusBadRequest)
		return
	}
	clientID, err := authz.MintClientID()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	secret, err := authz.MintPairingSecret()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Remote Managed Client"
	}
	c := authz.Client{
		ID:               clientID,
		Name:             name,
		RedirectURIs:     req.RedirectURIs,
		CreatedAt:        now,
		Tenant:           tenant,
		Route:            routeID,
		ClientMode:       "confidential",
		ClientSecretHash: authz.HashSecret(secret),
		RefreshPolicy:    req.RefreshPolicy,
	}
	if err := s.authz.Store().TryRegisterClientWithPendingGrant(c, tenant, routeID); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	status := "pending"
	if req.Approve {
		if err := s.authz.Store().ApproveGrantDirect(clientID, tenant, routeID); err != nil {
			_ = s.authz.Store().RevokeClient(clientID)
			if errors.Is(err, authz.ErrFederatedPolicyRequired) {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		status = "approved"
	}
	s.db.AuditKey("agent", tenant, keyID, "", "authz-register", "ok", "client "+clientID+" route "+routeID+" status "+status)
	writeJSON(w, http.StatusCreated, map[string]any{
		"route_id":       routeID,
		"tenant_id":      tenant,
		"client_id":      clientID,
		"client_secret":  secret,
		"refresh_policy": req.RefreshPolicy,
		"status":         status,
	})
}

// serveKeyPublicationAuthzDiagnosticToken mints a short-lived (60s), single-route,
// synthetic-tagged diagnostic bearer token exclusively for the route's Ed25519-signed
// publisher key so native MCP/Events verification can exercise the real public OAuth
// path without requiring operator token files or creating persistent visitor grants.
func (s *Server) serveKeyPublicationAuthzDiagnosticToken(w http.ResponseWriter, tenant, keyID, routeID string) {
	if s.authz == nil || s.authz.issuer == nil {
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
	jti, err := authz.MintClientID()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	routeURL := routeURLFor(s.mcpHost, s.mcpPort, routeID)
	issuerURL := issuerURLFor(s.mcpHost, s.mcpPort, routeID)
	exp := time.Now().UTC().Add(60 * time.Second)
	tok, err := s.authz.issuer.Mint(authz.TokenClaims{
		Issuer:    issuerURL,
		Subject:   authz.DiagnosticProbeSubject,
		Audience:  routeURL,
		Tenant:    tenant,
		Route:     routeID,
		Scope:     "mcp:tools",
		ID:        "diag_" + jti,
		Expiry:    exp.Unix(),
		TokenType: "diagnostic",
	})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.db.AuditKey("agent", tenant, keyID, "", "authz-diagnostic-token", "ok", "route "+routeID+" ttl=60s")
	writeJSON(w, http.StatusOK, map[string]any{
		"route_id":     routeID,
		"access_token": tok,
		"token_type":   "Bearer",
		"expires_at":   exp.Format(time.RFC3339),
		"synthetic":    true,
	})
}

func (s *Server) serveKeyPublicationTrustList(w http.ResponseWriter, tenant, keyID, routeID string) {
	var exists int
	if err := s.db.SQL().QueryRow(
		`SELECT 1 FROM mcp_publications WHERE route_id=? AND tenant_id=? AND owner_key_id=? AND revoked_at IS NULL`,
		routeID, tenant, keyID,
	).Scan(&exists); err != nil {
		http.Error(w, "unknown route", http.StatusNotFound)
		return
	}
	policies := []authz.ClientTrustPolicy{}
	if s.authz != nil {
		list, err := s.authz.Store().ListTrustPolicies(tenant, routeID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		policies = list
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"route_id":  routeID,
		"tenant_id": tenant,
		"policies":  policies,
	})
}

func (s *Server) serveKeyPublicationTrustAdd(w http.ResponseWriter, r *http.Request, tenant, keyID, routeID string) {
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
	var req struct {
		Kind         string   `json:"kind"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	uris := req.RedirectURIs
	if len(uris) == 0 {
		if kind == "" {
			http.Error(w, "kind or redirect_uris required", http.StatusBadRequest)
			return
		}
		preset, ok := authz.LookupTrustPreset(kind)
		if !ok {
			http.Error(w, "unknown trust preset: "+kind, http.StatusBadRequest)
			return
		}
		kind = preset.Kind
		uris = preset.RedirectURIs
	} else {
		if kind == "" {
			kind = "custom"
		}
	}
	cleanURIs, err := authz.ValidateTrustRedirectURIs(uris)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Idempotent: if an active policy on this route already pins the exact same
	// URI set, return it without duplicating rows.
	if existing, err := s.authz.Store().MatchTrustPolicy(tenant, routeID, cleanURIs); err == nil && existing != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"route_id":  routeID,
			"tenant_id": tenant,
			"policy":    existing,
			"status":    "existing",
		})
		return
	}
	polID, err := authz.MintTrustPolicyID()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	pol := authz.ClientTrustPolicy{
		ID:           polID,
		TenantID:     tenant,
		RouteID:      routeID,
		OwnerKeyID:   keyID,
		Kind:         kind,
		RedirectURIs: cleanURIs,
		Enabled:      true,
		CreatedAt:    time.Now().UTC(),
	}
	if err := s.authz.Store().CreateTrustPolicy(pol); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.db.AuditKey("agent", tenant, keyID, "", "authz-trust-add", "ok",
		"policy "+pol.ID+" kind "+pol.Kind+" route "+routeID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"route_id":  routeID,
		"tenant_id": tenant,
		"policy":    pol,
		"status":    "created",
	})
}

func (s *Server) serveKeyPublicationTrustRevoke(w http.ResponseWriter, tenant, keyID, routeID, idOrKind string) {
	n, committed, err := s.commitTrustPolicyRevocation(tenant, keyID, routeID, idOrKind)
	if err != nil {
		writeAuthorityOpError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"route_id":          routeID,
		"tenant_id":         tenant,
		"revoked":           n,
		"status":            "revoked",
		"cancelled_streams": committed.CancelledStreams,
	})
}

func (s *Server) serveKeyPublicationVisitorAuthGet(w http.ResponseWriter, tenant, keyID, routeID string) {
	var exists int
	if err := s.db.SQL().QueryRow(
		`SELECT 1 FROM mcp_publications WHERE route_id=? AND tenant_id=? AND owner_key_id=? AND revoked_at IS NULL`,
		routeID, tenant, keyID,
	).Scan(&exists); err != nil {
		http.Error(w, "unknown route", http.StatusNotFound)
		return
	}
	if s.authz == nil {
		http.Error(w, "managed authz unavailable", http.StatusConflict)
		return
	}
	pol, err := s.authz.Store().GetVisitorAuthPolicy(tenant, routeID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if pol == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"route_id":  routeID,
			"tenant_id": tenant,
			"policy":    nil,
		})
		return
	}
	redacted := pol.Redacted()
	writeJSON(w, http.StatusOK, map[string]any{
		"route_id":  routeID,
		"tenant_id": tenant,
		"policy":    redacted,
	})
}

func (s *Server) serveKeyPublicationVisitorAuthSet(w http.ResponseWriter, r *http.Request, tenant, keyID, routeID string) {
	var req struct {
		Mode            string   `json:"mode"`
		Issuer          string   `json:"issuer"`
		ClientID        string   `json:"client_id"`
		ClientSecret    string   `json:"client_secret"`
		AllowedSubjects []string `json:"allowed_subjects"`
		ClientPolicy    string   `json:"client_policy"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	saved, committed, err := s.commitVisitorPolicyMutation(tenant, keyID, routeID, authz.VisitorAuthPolicy{
		Mode:            req.Mode,
		Issuer:          req.Issuer,
		ClientID:        req.ClientID,
		ClientSecret:    req.ClientSecret,
		AllowedSubjects: req.AllowedSubjects,
		ClientPolicy:    req.ClientPolicy,
	})
	if err != nil {
		writeAuthorityOpError(w, err)
		return
	}
	var outPol any
	if saved != nil {
		r := saved.Redacted()
		outPol = r
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"route_id":          routeID,
		"tenant_id":         tenant,
		"policy":            outPol,
		"status":            "configured",
		"cancelled_streams": committed.CancelledStreams,
	})
}

func (s *Server) serveKeyPublicationVisitorAuthRevoke(w http.ResponseWriter, tenant, keyID, routeID string) {
	n, committed, err := s.commitVisitorPolicyRevocation(tenant, keyID, routeID)
	if err != nil {
		writeAuthorityOpError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"route_id":          routeID,
		"tenant_id":         tenant,
		"revoked":           n,
		"status":            "revoked",
		"cancelled_streams": committed.CancelledStreams,
	})
}

func (s *Server) serveKeyPublicationAuthzRevoke(w http.ResponseWriter, tenant, keyID, routeID, clientID string) {
	committed, err := s.commitClientRevocation(tenant, keyID, routeID, clientID)
	if err != nil {
		writeAuthorityOpError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"route_id":          routeID,
		"tenant_id":         tenant,
		"client_id":         clientID,
		"status":            "revoked",
		"cancelled_streams": committed.CancelledStreams,
	})
}

func (s *Server) serveKeyPublicationAuthorityPolicyGet(w http.ResponseWriter, tenant, keyID, routeID string) {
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
	pol, err := s.authz.Store().GetPublicationPolicy(tenant, routeID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"route_id":  routeID,
		"tenant_id": tenant,
		"policy":    pol,
	})
}

func (s *Server) serveKeyPublicationAuthorityPolicySet(w http.ResponseWriter, r *http.Request, tenant, keyID, routeID string) {
	var req struct {
		Purpose       authz.PublicationPurpose `json:"purpose"`
		AllowedScopes []string                 `json:"allowed_scopes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	saved, committed, err := s.commitPublicationPolicyMutation(tenant, keyID, routeID, authz.PublicationAuthorityPolicy{
		Purpose:       req.Purpose,
		AllowedScopes: req.AllowedScopes,
	})
	if err != nil {
		writeAuthorityOpError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"route_id":          routeID,
		"tenant_id":         tenant,
		"policy":            saved,
		"pruned_clients":    committed.PrunedClients,
		"cancelled_streams": committed.CancelledStreams,
	})
}

func (s *Server) serveKeyPublicationGrantScopesSet(w http.ResponseWriter, r *http.Request, tenant, keyID, routeID, clientID string) {
	var req struct {
		AllowedScopes []string `json:"allowed_scopes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	saved, committed, err := s.commitGrantScopesMutation(tenant, keyID, routeID, clientID, req.AllowedScopes)
	if err != nil {
		writeAuthorityOpError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"route_id":          saved.RouteID,
		"tenant_id":         saved.TenantID,
		"client_id":         saved.ClientID,
		"allowed_scopes":    saved.AllowedScopes,
		"policy_revision":   saved.PolicyRevision,
		"cancelled_streams": committed.CancelledStreams,
	})
}
