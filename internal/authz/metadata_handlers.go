package authz

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ProtectedResourceMetadata implements RFC 9728 for the route.
func (s *Server) ProtectedResourceMetadata() map[string]any {
	return map[string]any{
		"resource":                 s.RouteURL,
		"authorization_servers":    []string{s.IssuerURL},
		"bearer_methods_supported": []string{"header"},
	}
}

// AuthorizationServerMetadata implements RFC 8414 for the route.
func (s *Server) AuthorizationServerMetadata() map[string]any {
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
		"scopes_supported":                               s.supportedScopes(),
		"token_endpoint_auth_methods_supported":          []string{"none", "client_secret_basic", "client_secret_post"},
		"revocation_endpoint_auth_methods_supported":     []string{"none"},
		"resource_indicators_supported":                  true,
		"authorization_response_iss_parameter_supported": true,
	}
}

// ServeJWKS renders the route's key set.
func (s *Server) ServeJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := s.Issuer.JWKSJSON()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// registerReq is the RFC 7591 dynamic client registration request. Every
// client-supplied field is untrusted.
type registerReq struct {
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Scope                   string   `json:"scope"`
	LogoURI                 string   `json:"logo_uri"`
	ClientURI               string   `json:"client_uri"`
	SoftwareID              string   `json:"software_id"`
	// ApplicationType is the RFC 8251 "native"/"web" marker MCP clients
	// are expected to send. A "web" client must not use a loopback
	// redirect: the loopback exception exists for native applications
	// only, and an absent value is treated as unspecified (older
	// clients send nothing).
	ApplicationType string `json:"application_type"`
}

// parseAndValidateRegisterReq enforces RFC 7591 bounded-input, single-JSON,
// redirect-URI, and web-loopback validation shared by both ordinary public DCR
// and capability-bound enrollment registration (OCL-ENR-007 / §7).
func parseAndValidateRegisterReq(w http.ResponseWriter, r *http.Request) (*registerReq, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRegisterBody))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{
			"error":             "invalid_client_metadata",
			"error_description": "registration body too large",
		})
		return nil, false
	}
	var req registerReq
	dec := json.NewDecoder(strings.NewReader(string(body)))
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":             "invalid_client_metadata",
			"error_description": "malformed registration body",
		})
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":             "invalid_client_metadata",
			"error_description": "registration body must contain exactly one JSON value",
		})
		return nil, false
	}
	if len(req.ClientName) > MaxClientName {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{
			"error":             "invalid_client_metadata",
			"error_description": "client_name too long",
		})
		return nil, false
	}
	if len(req.RedirectURIs) > MaxClientURIs {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{
			"error":             "invalid_client_metadata",
			"error_description": "too many redirect_uris",
		})
		return nil, false
	}
	for _, uri := range req.RedirectURIs {
		if len(uri) > MaxRedirectURILength {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{
				"error":             "invalid_client_metadata",
				"error_description": "redirect_uri too long",
			})
			return nil, false
		}
	}
	if len(req.RedirectURIs) == 0 {
		http.Error(w, "redirect_uris is required", http.StatusBadRequest)
		return nil, false
	}
	for _, uri := range req.RedirectURIs {
		if err := ValidateRedirectURI(uri, req.RedirectURIs); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_redirect_uri", "error_description": err.Error()})
			return nil, false
		}
	}
	if strings.EqualFold(req.ApplicationType, "web") {
		for _, uri := range req.RedirectURIs {
			if u, perr := url.Parse(uri); perr == nil && isCanonicalLoopbackHost(u.Hostname()) {
				writeJSON(w, http.StatusBadRequest, map[string]string{
					"error":             "invalid_redirect_uri",
					"error_description": "a web client may not use a loopback redirect",
				})
				return nil, false
			}
		}
	}
	return &req, true
}

// ServeRegister implements RFC 7591 dynamic client registration. It creates a
// client with NO access: the client must still be approved by an operator for
// a specific route.
func (s *Server) ServeRegister(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	req, ok := parseAndValidateRegisterReq(w, r)
	if !ok {
		return
	}
	// SSRF hardening: the relay never fetches client-supplied URLs. The
	// metadata is stored for display/audit only.

	// Bounded registration: public DCR writes durable rows, so a route
	// may hold at most MaxClientsPerRoute clients. The atomic store step
	// evicts the oldest unrevoked registration with no grant when needed;
	// granted identities and revoked ID reservations remain durable. Old
	// abandoned registrations are also reclaimed on the maintenance
	// interval, so a flood cannot grow the table without bound.
	id, err := MintClientID()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	client := Client{
		ID:           id,
		Name:         req.ClientName,
		RedirectURIs: append([]string(nil), req.RedirectURIs...),
		CreatedAt:    time.Now(),
		Tenant:       s.tenant(),
		Route:        s.RouteID,
	}
	// OCL-005 & OCL-007: Dynamic client registration NEVER creates an active
	// grant. Unauthenticated registrations remain pending until resource-owner
	// authentication (federated OIDC or explicit operator approval) succeeds,
	// so registration floods are bounded and cleanly evictable by LRU/pruning.
	if err := s.Store.TryRegisterClientWithPendingGrant(client, s.tenant(), s.RouteID); err != nil {
		if err != ErrClientQuota {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client_metadata", "error_description": err.Error()})
			return
		}
		if _, perr := s.Store.PruneAbandonedClients(time.Now()); perr != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if err := s.Store.TryRegisterClientWithPendingGrant(client, s.tenant(), s.RouteID); err != nil {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{
				"error":             "invalid_client_metadata",
				"error_description": "registration quota for this route is exhausted",
			})
			return
		}
	}
	isSynth := IsSyntheticProbeRequest(r)
	_ = s.Store.RecordHostObservation(HostObservation{
		TenantID:       s.tenant(),
		RouteID:        s.RouteID,
		CanonicalURL:   s.RouteURL,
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
