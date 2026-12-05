package authz

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// enrollmentDiscoveryEligible reports whether discovery metadata may be served
// for this connection alias (OCL-ENR-001):
//   - OPEN (unexpired, unrevoked): onboarding discovery is active.
//   - REDEEMED (unrevoked): established connection retains its permanent
//     stable discovery identity even after enrollment authority is spent.
//   - REVOKED or EXPIRED-OPEN: fails closed with 410 Gone.
func enrollmentDiscoveryEligible(enr *Enrollment, now time.Time) bool {
	if enr == nil || enr.RevokedAt != nil || enr.State == EnrollmentStateRevoked {
		return false
	}
	if enr.State == EnrollmentStateRedeemed {
		return true
	}
	return enr.State == EnrollmentStateOpen && now.UTC().Before(enr.ExpiresAt)
}

// EnrollmentProtectedResourceMetadata returns RFC 9728 metadata using the
// connection's canonical stable ResourceURL and IssuerURL (s.RouteURL /
// s.IssuerURL), remaining stable before and after redemption (OCL-ENR-001).
func (s *Server) EnrollmentProtectedResourceMetadata(cap string) (map[string]any, int) {
	if !ValidEnrollmentCap(cap) {
		return nil, http.StatusNotFound
	}
	enr, err := s.Store.GetEnrollmentByCapHash(HashSecret(cap), s.tenant(), s.RouteID)
	if errors.Is(err, ErrEnrollmentNotFound) {
		return nil, http.StatusNotFound
	}
	if err != nil {
		return nil, http.StatusInternalServerError
	}
	if !enrollmentDiscoveryEligible(enr, time.Now().UTC()) {
		return nil, http.StatusGone
	}
	return map[string]any{
		"resource":                 s.RouteURL,
		"authorization_servers":    []string{s.IssuerURL},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         enr.AllowedScopes,
	}, http.StatusOK
}

// EnrollmentAuthorizationServerMetadata returns RFC 8414 metadata using the
// connection's canonical stable IssuerURL (s.IssuerURL), exposing all OAuth
// endpoints under that same connection identity so discovery, issuance,
// refresh, revocation, and admission agree strictly (OCL-ENR-001).
func (s *Server) EnrollmentAuthorizationServerMetadata(cap string) (map[string]any, int) {
	if !ValidEnrollmentCap(cap) {
		return nil, http.StatusNotFound
	}
	enr, err := s.Store.GetEnrollmentByCapHash(HashSecret(cap), s.tenant(), s.RouteID)
	if errors.Is(err, ErrEnrollmentNotFound) {
		return nil, http.StatusNotFound
	}
	if err != nil {
		return nil, http.StatusInternalServerError
	}
	if !enrollmentDiscoveryEligible(enr, time.Now().UTC()) {
		return nil, http.StatusGone
	}
	base := s.IssuerURL
	return map[string]any{
		"issuer":                                         base,
		"authorization_endpoint":                         base + "/authorize",
		"token_endpoint":                                 base + "/token",
		"registration_endpoint":                          base + "/register",
		"revocation_endpoint":                            base + "/revoke",
		"jwks_uri":                                       base + "/jwks",
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"scopes_supported":                               enr.AllowedScopes,
		"token_endpoint_auth_methods_supported":          []string{"none", "client_secret_basic", "client_secret_post"},
		"revocation_endpoint_auth_methods_supported":     []string{"none"},
		"resource_indicators_supported":                  true,
		"authorization_response_iss_parameter_supported": true,
	}, http.StatusOK
}

// ServeEnrollmentRegister handles RFC 7591 provisional client registration
// bound to an open enrollment capability (OCL-ENR-002). Registration does NOT
// spend enrollment authority or grant tool access; final settlement occurs
// atomically at PKCE-verified authorization-code exchange.
func (s *Server) ServeEnrollmentRegister(w http.ResponseWriter, r *http.Request, cap string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !ValidEnrollmentCap(cap) {
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error":             "invalid_client_metadata",
			"error_description": "unknown enrollment capability",
		})
		return
	}
	req, ok := parseAndValidateRegisterReq(w, r)
	if !ok {
		return
	}

	id, err := MintClientID()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	client := Client{
		ID:           id,
		Name:         req.ClientName,
		RedirectURIs: append([]string(nil), req.RedirectURIs...),
		CreatedAt:    time.Now().UTC(),
		Tenant:       s.tenant(),
		Route:        s.RouteID,
		ClientMode:   "public",
	}
	enr, err := s.Store.RegisterEnrollmentCandidate(HashSecret(cap), s.tenant(), s.RouteID, client, time.Now().UTC())
	if err != nil {
		switch {
		case errors.Is(err, ErrEnrollmentNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "invalid_client_metadata", "error_description": "unknown enrollment"})
		case errors.Is(err, ErrEnrollmentExpired), errors.Is(err, ErrEnrollmentConsumed), errors.Is(err, ErrEnrollmentRevoked), errors.Is(err, ErrAuthorityRevoked), errors.Is(err, ErrPublicationNotFound):
			writeJSON(w, http.StatusGone, map[string]string{"error": "invalid_client_metadata", "error_description": "enrollment is expired, revoked, or already redeemed"})
		case errors.Is(err, ErrEnrollmentQuota), errors.Is(err, ErrClientQuota):
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "invalid_client_metadata", "error_description": "enrollment registration quota exhausted"})
		case errors.Is(err, ErrFederatedPolicyRequired):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "invalid_client_metadata", "error_description": err.Error()})
		default:
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
		return
	}
	_ = s.Store.AuditAuthz("client", s.tenant(), s.RouteID, id, "enrollment-register", "ok", "provisional candidate for enrollment "+enr.ID)
	isSynth := IsSyntheticProbeRequest(r)
	_ = s.Store.RecordHostObservation(HostObservation{
		TenantID:       s.tenant(),
		RouteID:        s.RouteID,
		CanonicalURL:   RedactEnrollmentCap(s.RouteURL),
		ClientID:       id,
		ClientKind:     ClassifyClientKind(client.RedirectURIs, isSynth),
		Stage:          StageClientRegistered,
		ResultCategory: "ok",
		IsSynthetic:    isSynth,
		ObservedAt:     time.Now().UTC(),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  id,
		"client_name":                req.ClientName,
		"redirect_uris":              req.RedirectURIs,
		"token_endpoint_auth_method": "none",
	})
}

// ServeEnrollmentAuthorize prepares a single-use PKCE-bound authorization code
// for a registered provisional candidate without spending the enrollment yet
// (OCL-ENR-002). Omitted scope derives from the intersection of the enrollment
// ceiling and current publication policy (OCL-ENR-009).
func (s *Server) ServeEnrollmentAuthorize(w http.ResponseWriter, r *http.Request, cap string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !ValidEnrollmentCap(cap) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "invalid_request", "error_description": "unknown enrollment"})
		return
	}
	q := r.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	responseType := q.Get("response_type")
	state := q.Get("state")
	challenge := q.Get("code_challenge")
	challengeMethod := q.Get("code_challenge_method")
	resource := q["resource"]

	client, err := s.scopedClient(clientID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client"})
		return
	}
	if client.RevokedAt != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client", "error_description": "client revoked"})
		return
	}
	if err := ValidateRedirectURI(redirectURI, client.RedirectURIs); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": err.Error()})
		return
	}

	if responseType != "code" {
		redirectAuthorizationError(w, r, redirectURI, state, "unsupported_response_type", "only response_type=code is supported", s.IssuerURL)
		return
	}
	if !hasExactResource(resource, s.RouteURL) {
		redirectAuthorizationError(w, r, redirectURI, state, "invalid_target", "resource must match this connection's canonical resource URL", s.IssuerURL)
		return
	}
	if challengeMethod != "S256" || challenge == "" {
		redirectAuthorizationError(w, r, redirectURI, state, "invalid_request", "PKCE S256 required", s.IssuerURL)
		return
	}
	if err := ValidateCodeChallengeS256(challenge); err != nil {
		redirectAuthorizationError(w, r, redirectURI, state, "invalid_request", err.Error(), s.IssuerURL)
		return
	}

	// OCL-ENR-009: When scope is omitted, intersect enrollment ceiling with
	// publication authority policy rather than defaulting to broader scopes.
	rawScope := strings.TrimSpace(q.Get("scope"))
	var grantedScope string
	if rawScope == "" {
		enr, gerr := s.Store.GetEnrollmentByCapHash(HashSecret(cap), s.tenant(), s.RouteID)
		if gerr != nil {
			redirectAuthorizationError(w, r, redirectURI, state, "access_denied", "enrollment unavailable", s.IssuerURL)
			return
		}
		pubPol, polErr := s.effectivePublicationPolicy()
		if polErr != nil {
			redirectAuthorizationError(w, r, redirectURI, state, "server_error", "publication authority policy unavailable", s.IssuerURL)
			return
		}
		eff := IntersectScopes(enr.AllowedScopes, pubPol.EffectiveAllowedScopes())
		if len(eff) == 0 {
			redirectAuthorizationError(w, r, redirectURI, state, "invalid_scope", "no permitted scopes available for enrollment", s.IssuerURL)
			return
		}
		grantedScope = strings.Join(eff, " ")
	} else {
		var serr error
		grantedScope, serr = s.normalizeGrantedScopes(rawScope)
		if serr != nil {
			redirectAuthorizationError(w, r, redirectURI, state, "invalid_scope", serr.Error(), s.IssuerURL)
			return
		}
	}

	codeStr, err := MintCode()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	code := Code{
		Code:            codeStr,
		ClientID:        clientID,
		Tenant:          s.tenant(),
		Route:           s.RouteID,
		RedirectURI:     redirectURI,
		Challenge:       challenge,
		ChallengeMethod: "S256",
		Scope:           grantedScope,
		ExpiresAt:       time.Now().UTC().Add(s.codeTTL()),
	}
	enr, err := s.Store.PrepareEnrollmentAuthCode(HashSecret(cap), clientID, s.tenant(), s.RouteID, code, time.Now().UTC())
	if err != nil {
		_ = s.Store.AuditAuthz("client", s.tenant(), s.RouteID, clientID, "enrollment-authorize", "denied", RedactEnrollmentCap(err.Error()))
		redirectAuthorizationError(w, r, redirectURI, state, "access_denied", "enrollment is expired, revoked, already used, or not bound to this client", s.IssuerURL)
		return
	}
	_ = s.Store.AuditAuthz("client", s.tenant(), s.RouteID, clientID, "enrollment-authorize", "ok", "prepared auth code for enrollment "+enr.ID)

	u, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	params := u.Query()
	params.Set("code", codeStr)
	if state != "" {
		params.Set("state", state)
	}
	params.Set("iss", s.IssuerURL)
	u.RawQuery = params.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}
