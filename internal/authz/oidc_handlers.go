package authz

import (
	"net/http"
	"strings"
	"time"
)

func (s *Server) oidcTxTTL() time.Duration {
	if s.OIDCTxTTL > 0 {
		return s.OIDCTxTTL
	}
	return DefaultOIDCTxTTL
}

func (s *Server) oidcClient() *OIDCClient {
	if s.OIDCClient != nil {
		return s.OIDCClient
	}
	return &OIDCClient{}
}

func (s *Server) oidcCallbackURL() string {
	return s.IssuerURL + "/callback"
}

// startFederatedOIDC enforces client policy eligibility (exact redirect URI
// match against an active ClientTrustPolicy when configured), creates a
// single-use transaction-bound OIDC state+nonce+PKCE record, and redirects the
// resource owner to the configured OIDC provider (OCL-005).
func (s *Server) startFederatedOIDC(w http.ResponseWriter, r *http.Request, vp *VisitorAuthPolicy, client *Client, redirectURI, codeChallenge, clientState, resource, scope string) {
	var trustPolicyID string
	matchedPolicy, merr := s.Store.MatchTrustPolicy(s.tenant(), s.RouteID, client.RedirectURIs)
	if merr != nil {
		redirectAuthorizationError(w, r, redirectURI, clientState, "server_error", "trust policy check failed", s.IssuerURL)
		return
	}
	if vp.ClientPolicy != "" {
		if matchedPolicy == nil {
			_ = s.Store.AuditAuthz("visitor", s.tenant(), s.RouteID, client.ID, "federated-authorize", "denied", "client redirect does not match required client_policy "+vp.ClientPolicy)
			redirectAuthorizationError(w, r, redirectURI, clientState, "access_denied", "client does not satisfy route client_policy", s.IssuerURL)
			return
		}
		if vp.ClientPolicy != "custom" && matchedPolicy.Kind != vp.ClientPolicy {
			_ = s.Store.AuditAuthz("visitor", s.tenant(), s.RouteID, client.ID, "federated-authorize", "denied", "client_policy kind mismatch")
			redirectAuthorizationError(w, r, redirectURI, clientState, "access_denied", "client does not satisfy route client_policy", s.IssuerURL)
			return
		}
		trustPolicyID = matchedPolicy.ID
	} else if matchedPolicy != nil {
		trustPolicyID = matchedPolicy.ID
	}

	if n, err := s.Store.CountPendingOIDCTransactions(s.tenant(), s.RouteID); err != nil {
		redirectAuthorizationError(w, r, redirectURI, clientState, "server_error", "internal error", s.IssuerURL)
		return
	} else if n >= MaxPendingOIDCTxPerRoute {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error":             "invalid_request",
			"error_description": "too many pending federated login transactions for this route",
		})
		return
	}

	oidcState, err := mintRandomToken("ost_", 24)
	if err != nil {
		redirectAuthorizationError(w, r, redirectURI, clientState, "server_error", "internal error", s.IssuerURL)
		return
	}
	oidcNonce, err := mintRandomToken("onc_", 24)
	if err != nil {
		redirectAuthorizationError(w, r, redirectURI, clientState, "server_error", "internal error", s.IssuerURL)
		return
	}
	pkceVerifier, err := mintRandomToken("opk_", 36)
	if err != nil {
		redirectAuthorizationError(w, r, redirectURI, clientState, "server_error", "internal error", s.IssuerURL)
		return
	}
	idpAuthURL, err := s.oidcClient().BuildAuthorizeURL(r.Context(), vp.Issuer, vp.ClientID, s.oidcCallbackURL(), oidcState, oidcNonce, pkceVerifier)
	if err != nil {
		_ = s.Store.AuditAuthz("visitor", s.tenant(), s.RouteID, client.ID, "federated-authorize", "error", "oidc discovery failed")
		redirectAuthorizationError(w, r, redirectURI, clientState, "server_error", "identity provider unavailable", s.IssuerURL)
		return
	}
	if err := s.Store.CreateOIDCTransaction(OIDCTransaction{
		State:          oidcState,
		Nonce:          oidcNonce,
		PKCEVerifier:   pkceVerifier,
		ClientID:       client.ID,
		Tenant:         s.tenant(),
		Route:          s.RouteID,
		RedirectURI:    redirectURI,
		CodeChallenge:  codeChallenge,
		ClientState:    clientState,
		Resource:       resource,
		Scope:          scope,
		TrustPolicyID:  trustPolicyID,
		PolicyRevision: vp.Revision,
		ExpiresAt:      time.Now().UTC().Add(s.oidcTxTTL()),
	}); err != nil {
		redirectAuthorizationError(w, r, redirectURI, clientState, "server_error", "internal error", s.IssuerURL)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, idpAuthURL, http.StatusFound)
}

// ServeOIDCCallback completes federated resource-owner authentication after
// the upstream OIDC provider redirects back to /r/<route-id>/oauth/callback
// (OCL-005). It validates state, exchanges the code with PKCE via oauth2,
// verifies the id_token via go-oidc/v3 (signature, issuer, audience, azp,
// nonce, expiry), and then atomically validates client, publication, trust
// policy, visitor policy state & revision, subject allowlist, and revocation
// inside ONE store transaction before activating the grant.
func (s *Server) ServeOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	oidcState := strings.TrimSpace(q.Get("state"))
	idpCode := strings.TrimSpace(q.Get("code"))
	idpErr := strings.TrimSpace(q.Get("error"))
	if oidcState == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "missing state"})
		return
	}
	tx, err := s.Store.ConsumeOIDCTransaction(oidcState, s.tenant(), s.RouteID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "invalid or expired federated transaction"})
		return
	}
	if idpErr != "" {
		_ = s.Store.AuditAuthz("visitor", s.tenant(), s.RouteID, tx.ClientID, "federated-callback", "denied", "idp error "+idpErr)
		redirectAuthorizationError(w, r, tx.RedirectURI, tx.ClientState, "access_denied", "identity provider denied authentication", s.IssuerURL)
		return
	}
	if idpCode == "" {
		redirectAuthorizationError(w, r, tx.RedirectURI, tx.ClientState, "access_denied", "missing identity provider authorization code", s.IssuerURL)
		return
	}
	client, cerr := s.scopedClient(tx.ClientID)
	if cerr != nil || client.RevokedAt != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client", "error_description": "client revoked"})
		return
	}
	if existingGrant, gerr := s.Store.GetGrant(tx.ClientID, s.tenant(), s.RouteID); gerr == nil && existingGrant != nil && existingGrant.Status == GrantRevoked {
		redirectAuthorizationError(w, r, tx.RedirectURI, tx.ClientState, "access_denied", "client grant revoked", s.IssuerURL)
		return
	}
	vp, vperr := s.Store.GetVisitorAuthPolicy(s.tenant(), s.RouteID)
	if vperr != nil || !vp.IsActiveFederated() || (tx.PolicyRevision > 0 && vp.Revision != tx.PolicyRevision) {
		redirectAuthorizationError(w, r, tx.RedirectURI, tx.ClientState, "access_denied", "federated visitor auth policy inactive or changed", s.IssuerURL)
		return
	}
	subject, exErr := s.oidcClient().ExchangeAndVerify(
		r.Context(), vp.Issuer, vp.ClientID, vp.ClientSecret,
		idpCode, s.oidcCallbackURL(), tx.PKCEVerifier, tx.Nonce,
	)
	if exErr != nil {
		_ = s.Store.AuditAuthz("visitor", s.tenant(), s.RouteID, tx.ClientID, "federated-callback", "denied", "oidc exchange or verification failed")
		redirectAuthorizationError(w, r, tx.RedirectURI, tx.ClientState, "access_denied", "identity provider authentication failed", s.IssuerURL)
		return
	}
	// Atomically re-verify client, publication, trust policy, visitor policy
	// state & revision, allowed issuer/subject, and grant revocation inside
	// ONE store transaction before activating the grant (eliminates TOCTOU).
	act := FederatedGrantActivation{
		ClientID:               tx.ClientID,
		Tenant:                 s.tenant(),
		Route:                  s.RouteID,
		RedirectURI:            tx.RedirectURI,
		ExpectedPolicyRevision: tx.PolicyRevision,
		TrustPolicyID:          tx.TrustPolicyID,
		OwnerIssuer:            vp.Issuer,
		OwnerSubject:           subject,
	}
	if err := s.Store.ApproveFederatedGrantAtomic(act); err != nil {
		_ = s.Store.AuditAuthz("visitor", s.tenant(), s.RouteID, tx.ClientID, "federated-callback", "denied", "atomic federated grant activation denied")
		redirectAuthorizationError(w, r, tx.RedirectURI, tx.ClientState, "access_denied", "grant authorization failed", s.IssuerURL)
		return
	}
	fedGrant, fgErr := s.Store.GetGrant(tx.ClientID, s.tenant(), s.RouteID)
	pubPol, polErr := s.effectivePublicationPolicy()
	if polErr != nil {
		_ = s.Store.AuditAuthz("visitor", s.tenant(), s.RouteID, tx.ClientID, "federated-callback", "error", "publication policy unavailable")
		redirectAuthorizationError(w, r, tx.RedirectURI, tx.ClientState, "server_error", "publication authority policy unavailable", s.IssuerURL)
		return
	}
	if fgErr != nil || ValidateScopeAuthority(tx.Scope, fedGrant, pubPol) != nil {
		_ = s.Store.AuditAuthz("visitor", s.tenant(), s.RouteID, tx.ClientID, "federated-callback", "denied", "requested scope exceeds federated grant authority")
		redirectAuthorizationError(w, r, tx.RedirectURI, tx.ClientState, "access_denied", "requested scope exceeds client grant authority", s.IssuerURL)
		return
	}
	_ = s.Store.AuditAuthz("visitor", s.tenant(), s.RouteID, tx.ClientID, "authz-federated-authorize", "ok",
		"iss="+vp.Issuer+" sub="+subject+" policy="+tx.TrustPolicyID)
	s.issueCode(w, r, tx.ClientID, tx.RedirectURI, tx.CodeChallenge, "S256", tx.ClientState, tx.Scope)
}
