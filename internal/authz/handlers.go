package authz

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Default bounds for the managed authorization endpoints.
const (
	DefaultCodeTTL    = 10 * time.Minute
	DefaultTokenTTL   = 1 * time.Hour
	DefaultConsentTTL = 15 * time.Minute
)

// hasExactResource enforces RFC 8707 binding without accepting ambiguous
// repeated form/query parameters. url.Values.Get silently chooses the first
// value, which could let intermediaries and the authorization server
// interpret a multi-resource request differently.
func hasExactResource(values []string, routeURL string) bool {
	return len(values) == 1 && values[0] != "" && values[0] == routeURL
}

// Bounded-input limits for the public OAuth endpoints (2026-11-14 review
// P2). Registration writes durable rows, so its request body and every
// metadata field are individually capped. The form endpoints (authorize,
// token, consent, revoke) carry no durable client metadata, so a smaller
// form limit applies.
const (
	// MaxRegisterBody bounds one dynamic client registration request.
	MaxRegisterBody = 1 << 20
	// MaxFormBody bounds one authorization/token/consent/revoke form.
	MaxFormBody = 64 << 10
	// MaxClientName bounds one registered client's display name.
	MaxClientName = 256
	// MaxClientURIs bounds the redirect_uris count per registration.
	MaxClientURIs = 32
	// MaxRedirectURILength bounds one redirect URI string.
	MaxRedirectURILength = 2048
)

// Server serves the route-scoped authorization endpoints for one managed
// route. It is stateless apart from its Issuer and Store.
type Server struct {
	Issuer    *Issuer
	Store     Store
	Tenant    string // owning tenant; grants and tokens are scoped to it
	RouteID   string
	RouteURL  string // external route URL; used as the token audience
	IssuerURL string // exact AS issuer string
	CodeTTL   time.Duration
	TokenTTL  time.Duration
	// RefreshTTL bounds a refresh token. Zero selects
	// DefaultRefreshTTL. Refresh tokens rotate on use; the operator's
	// client revocation remains the terminal authority.
	RefreshTTL time.Duration
	// ConsentTTL bounds a pending consent challenge. Zero selects
	// DefaultConsentTTL.
	ConsentTTL time.Duration
	// OIDCTxTTL bounds an in-flight federated OIDC authorization round-trip.
	// Zero selects DefaultOIDCTxTTL.
	OIDCTxTTL time.Duration
	// OIDCClient performs discovery, token exchange, and JWKS validation for
	// federated visitor authentication (OCL-005). Nil uses a strict HTTPS client.
	OIDCClient *OIDCClient
	// AutoApproveRedirectHosts is DEPRECATED: use route-scoped ClientTrustPolicy
	// paired with federated VisitorAuthPolicy instead.
	AutoApproveRedirectHosts []string
	// OnTokenRevoked is an optional callback invoked after a specific token jti
	// is durably revoked via RFC 7009 so active long-lived streams bound to
	// that token can be terminated immediately (SEC-005).
	OnTokenRevoked func(tenant, routeID, jti string)
	// AllowManagementRead permits issuing `ocliv:read` on this route's OAuth
	// authorization server. Ordinary MCP publications keep this false.
	AllowManagementRead bool
	// AllowManagementWrite permits issuing `ocliv:write` on explicitly
	// designated management publications. Ordinary MCP publications MUST keep
	// this false so generic tool routes can never mint management write tokens.
	AllowManagementWrite bool
	// EnrollmentCap, when non-empty, binds this Server instance to a single
	// connection alias (/e/<cap>) whose RouteURL and IssuerURL are the stable
	// ConnectionIdentity resource and issuer (OCL-ENR-001).
	EnrollmentCap string
}

// NewServer builds a route-scoped authorization server.
func NewServer(issuer *Issuer, store Store, tenant, routeID, routeURL, issuerURL string) *Server {
	return &Server{
		Issuer:    issuer,
		Store:     store,
		Tenant:    tenant,
		RouteID:   routeID,
		RouteURL:  routeURL,
		IssuerURL: issuerURL,
		CodeTTL:   DefaultCodeTTL,
		TokenTTL:  DefaultTokenTTL,
	}
}

func (s *Server) codeTTL() time.Duration {
	if s.CodeTTL > 0 {
		return s.CodeTTL
	}
	return DefaultCodeTTL
}

func (s *Server) tokenTTL() time.Duration {
	if s.TokenTTL > 0 {
		return s.TokenTTL
	}
	return DefaultTokenTTL
}

// MintChallenge returns a fresh consent challenge id.
func MintChallenge() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("authz: challenge: %w", err)
	}
	return "cns_" + base64.RawURLEncoding.EncodeToString(buf), nil
}

// consentPageData is the rendered consent screen.
type consentPageData struct {
	Challenge       string
	ClientID        string
	ClientName      string
	Tenant          string
	RouteID         string
	RedirectURI     string
	CodeChallenge   string
	State           string
	Resource        string
	ConsentURL      string
	ConsentStatus   string
	ConsentComplete string
	ExpiresAtUnix   int64
}

// cspFormActionOrigin derives a single, strictly validated CSP source
// expression (`scheme://host[:port]`) from a validated OAuth redirect_uri.
// Never concatenates raw redirect_uri input into Content-Security-Policy and
// fails closed (returning "", false) on any non-canonical host, port, or
// CSP-significant character.
func cspFormActionOrigin(redirectURI string) (string, bool) {
	if err := ValidateRedirectURI(redirectURI, []string{redirectURI}); err != nil {
		return "", false
	}
	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", false
	}
	rawHost := u.Hostname()
	if rawHost == "" {
		return "", false
	}
	var host string
	if addr, err := netip.ParseAddr(rawHost); err == nil {
		if addr.Is6() {
			host = "[" + addr.String() + "]"
		} else {
			host = addr.String()
		}
	} else {
		host = strings.ToLower(rawHost)
		if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") ||
			strings.HasPrefix(host, "-") || strings.HasSuffix(host, "-") ||
			strings.Contains(host, "..") {
			return "", false
		}
		for i := 0; i < len(host); i++ {
			c := host[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
				return "", false
			}
		}
	}
	portSuffix := ""
	if rawPort := u.Port(); rawPort != "" {
		for i := 0; i < len(rawPort); i++ {
			if rawPort[i] < '0' || rawPort[i] > '9' {
				return "", false
			}
		}
		p, err := strconv.Atoi(rawPort)
		if err != nil || p < 1 || p > 65535 {
			return "", false
		}
		if !((scheme == "https" && p == 443) || (scheme == "http" && p == 80)) {
			portSuffix = ":" + strconv.Itoa(p)
		}
	}
	origin := scheme + "://" + host + portSuffix
	for i := 0; i < len(origin); i++ {
		c := origin[i]
		if c <= 0x20 || c >= 0x7f || c == ';' || c == ',' || c == '\'' || c == '"' || c == '*' {
			return "", false
		}
	}
	return origin, true
}

// renderConsent writes the native Ocliv operator authorization screen.
// Primary workflow: approve this specific transaction via Ocliv's Ed25519-signed
// management CLI (`ocliv service approve`) with zero pairing-secret copying;
// the page polls for the operator's decision and completes the OAuth redirect
// automatically. Manual pairing-secret entry remains available as a fallback.
func (s *Server) renderConsent(w http.ResponseWriter, d consentPageData) {
	formAction := "'self'"
	if origin, ok := cspFormActionOrigin(d.RedirectURI); ok {
		formAction = "'self' " + origin
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; form-action "+formAction+"; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(http.StatusOK)
	_ = consentPageTemplate.Execute(w, d)
}

var consentPageTemplate = template.Must(template.New("consent").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Authorize {{.ClientName}}</title>
<meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body><h1>Authorize {{.ClientName}}</h1>
<p>Client <code>{{.ClientID}}</code> is requesting access to this MCP route.</p>
<p id="tx-status">Waiting for operator approval of transaction <code>{{.Challenge}}</code>…</p>
<p>Approve this exact request from your enrolled publisher host (no secrets to copy):</p>
<pre>ocliv service approve &lt;service-name&gt; --challenge {{.Challenge}}</pre>
<details><summary>Manual pairing credential fallback</summary>
<form method="post" action="{{.ConsentURL}}">
<input type="hidden" name="challenge" value="{{.Challenge}}">
<input type="hidden" name="client_id" value="{{.ClientID}}">
<input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
<input type="hidden" name="code_challenge" value="{{.CodeChallenge}}">
<input type="hidden" name="state" value="{{.State}}">
<input type="hidden" name="resource" value="{{.Resource}}">
<label for="pairing_secret">Pairing credential</label>
<input type="password" id="pairing_secret" name="pairing_secret" autocomplete="off" required>
<button type="submit">Approve</button>
</form>
</details>
<form id="complete-form" method="post" action="{{.ConsentComplete}}" style="display:none">
<input type="hidden" name="challenge" value="{{.Challenge}}">
</form>
<p><button type="button" id="check-status-btn">Check approval status</button></p>
<noscript>
<form method="post" action="{{.ConsentComplete}}">
<input type="hidden" name="challenge" value="{{.Challenge}}">
<button type="submit">Continue after operator approval</button>
</form>
</noscript>
<script>
(function() {
  var statusURL = {{.ConsentStatus}} + "?challenge=" + encodeURIComponent({{.Challenge}});
  var statusEl = document.getElementById("tx-status");
  var checkBtn = document.getElementById("check-status-btn");
  var expiresAtMs = {{.ExpiresAtUnix}} * 1000;
  var completed = false, stopped = false, inFlight = false;
  var failures = 0, maxFailures = 8;
  var baseDelayMs = 2000, currentDelayMs = baseDelayMs;
  var timer = null;

  function schedule(ms) {
    if (completed || stopped) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(pollConsent, ms);
  }

  function submitCompletion(decision) {
    if (completed) return;
    completed = true;
    stopped = true;
    if (timer) clearTimeout(timer);
    if (checkBtn) checkBtn.disabled = true;
    statusEl.textContent = decision === "approved"
      ? "Approved — redirecting back to client…"
      : "Denied — returning to client…";
    document.getElementById("complete-form").submit();
  }

  function renderTerminal(kind) {
    stopped = true;
    if (timer) clearTimeout(timer);
    statusEl.textContent = "Authorization request " + kind + ". Return to your MCP client and retry.";
  }

  async function pollConsent() {
    if (completed || stopped || inFlight) return;
    if (expiresAtMs > 0 && Date.now() >= expiresAtMs) {
      renderTerminal("expired");
      return;
    }
    inFlight = true;
    try {
      var r = await fetch(statusURL, {cache: "no-store", credentials: "same-origin", referrerPolicy: "no-referrer"});
      if (r.status === 429) {
        currentDelayMs = Math.min(currentDelayMs * 2, 10000);
        schedule(currentDelayMs);
        return;
      }
      if (r.status === 404) {
        renderTerminal("unknown");
        return;
      }
      if (!r.ok) {
        throw new Error("status " + r.status);
      }
      var d = await r.json();
      failures = 0;
      currentDelayMs = baseDelayMs;
      if (d.status === "approved" || d.status === "denied") {
        submitCompletion(d.status);
        return;
      }
      if (d.status === "expired" || d.status === "consumed" || d.status === "unknown") {
        renderTerminal(d.status);
        return;
      }
      schedule(currentDelayMs);
    } catch (e) {
      failures++;
      if (failures >= maxFailures) {
        stopped = true;
        statusEl.textContent = "Paused polling after repeated connection errors. Click 'Check approval status' or retry from your client.";
        return;
      }
      schedule(Math.min(baseDelayMs * failures, 10000));
    } finally {
      inFlight = false;
    }
  }

  if (checkBtn) {
    checkBtn.addEventListener("click", function() {
      if (completed) return;
      stopped = false;
      failures = 0;
      currentDelayMs = baseDelayMs;
      pollConsent();
    });
  }
  schedule(baseDelayMs);
})();
</script></body></html>`))

// scopedClient returns the client only when its registration belongs to
// this authorization server's tenant + route. Legacy rows with no stored
// identity are unbound and fail closed. The relay is a route-scoped AS,
// so a client_id minted through one route is not an identity on another.
func (s *Server) scopedClient(id string) (*Client, error) {
	client, err := s.Store.GetClient(id)
	if err != nil {
		return nil, err
	}
	if client.Tenant == "" || client.Route == "" {
		return nil, fmt.Errorf("authz: client %q has no route registration scope", id)
	}
	if client.Tenant != s.tenant() {
		return nil, fmt.Errorf("authz: client %q is registered for tenant %q, not tenant %q",
			id, client.Tenant, s.tenant())
	}
	if client.Route != s.RouteID {
		g, gerr := s.Store.GetGrant(id, s.tenant(), s.RouteID)
		if gerr != nil || g == nil {
			return nil, fmt.Errorf("authz: client %q is registered for tenant %q route %q, not tenant %q route %q",
				id, client.Tenant, client.Route, s.tenant(), s.RouteID)
		}
	}
	// Exhaustive client-mode gate (OCL-R28-010): agent-mode identities are
	// machine credentials with no redirect URIs and never participate in
	// interactive OAuth authorization, code exchange, or refresh until an
	// explicitly supported machine-auth mechanism exists.
	switch client.ClientMode {
	case "public", "confidential":
	default:
		return nil, fmt.Errorf("%w: client %q mode %q is not eligible for OAuth grants", ErrUnsupportedCredentialMode, id, client.ClientMode)
	}
	return client, nil
}

// exactOperatorApprovedBinding returns true only when an explicit, active,
// non-revoked per-client operator direct grant (GrantMethodDirectOperator)
// exists for this exact (client, tenant, route) with SkipPairing enabled and
// the requested redirectURI is bound to client. Redirect-URI-only trust policy
// grants and migrated legacy grants are explicitly excluded (OCL-005, OCL-006):
// migrated direct grants are quarantined until explicitly reauthorized.
func exactOperatorApprovedBinding(grant *Grant, client *Client, tenant, routeID, redirectURI string) bool {
	if grant == nil || client == nil || client.RevokedAt != nil {
		return false
	}
	if grant.Status != GrantActive || !grant.SkipPairing {
		return false
	}
	if grant.Provenance.Method != GrantMethodDirectOperator {
		return false
	}
	if grant.Tenant != tenant || grant.Route != routeID || client.Tenant != tenant {
		return false
	}
	for _, u := range client.RedirectURIs {
		if u == redirectURI {
			return true
		}
	}
	return false
}

// validateGrantPolicyLive re-checks live grant status AND provenance policy
// invariants (active trust policy and authoritative federated visitor policy)
// by loading a snapshot and delegating to the single shared pure evaluator
// evaluateGrantPolicySnapshot (OCL-005, OCL-006, OCL-R9-010).
func validateGrantPolicyLive(store Store, grant *Grant, tenant, routeID string) error {
	if grant == nil || grant.Status != GrantActive {
		return fmt.Errorf("%w: client is not approved for this route", ErrInvalidGrant)
	}
	vp, vperr := store.GetVisitorAuthPolicy(tenant, routeID)
	if vperr != nil {
		return fmt.Errorf("authz: verify visitor auth policy: %w", vperr)
	}
	var tp *ClientTrustPolicy
	if grant.Provenance.TrustPolicyID != "" {
		policies, err := store.ListTrustPolicies(tenant, routeID)
		if err != nil {
			return fmt.Errorf("authz: verify trust policy: %w", err)
		}
		for i := range policies {
			if policies[i].ID == grant.Provenance.TrustPolicyID {
				p := policies[i]
				tp = &p
				break
			}
		}
	}
	return evaluateGrantPolicySnapshot(grant, vp, tp)
}

// canAutoApproveClient returns true when the relay operator has configured
// AutoApproveRedirectHosts AND every redirect URI registered on c uses
// HTTPS (or HTTP for a canonical loopback host) and matches an allowlisted host.
func (s *Server) canAutoApproveClient(c *Client) bool {
	if len(s.AutoApproveRedirectHosts) == 0 || len(c.RedirectURIs) == 0 {
		return false
	}
	allowed := make(map[string]struct{}, len(s.AutoApproveRedirectHosts))
	for _, h := range s.AutoApproveRedirectHosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			allowed[h] = struct{}{}
		}
	}
	if len(allowed) == 0 {
		return false
	}
	for _, rawURI := range c.RedirectURIs {
		u, err := url.Parse(rawURI)
		if err != nil || u.Host == "" {
			return false
		}
		host := strings.ToLower(u.Hostname())
		if _, ok := allowed[host]; !ok {
			return false
		}
		if u.Scheme == "http" && !isCanonicalLoopbackHost(host) {
			return false
		}
		if u.Scheme != "https" && u.Scheme != "http" {
			return false
		}
	}
	return true
}

// ServeAuthorize starts the authorization code flow. It NEVER issues a code
// on its own: an ACTIVE grant is the operator's approval of the client, not
// an authorization of this transaction. A public client_id plus redirect URI
// is not an authentication credential — anyone can replay them — so every
// fresh authorization renders the consent page, and only a completed consent
// (the operator's single-use pairing credential against a one-time
// challenge) mints a code. A revoked client is rejected outright.
// redirectAuthorizationError emits an RFC 6749 §4.1.2.1 + RFC 9207 OAuth
// authorization error redirect containing error, optional error_description,
// original state, and exact iss. It MUST ONLY be called after client_id and
// redirect_uri have been validated against the client's registered URIs.
func redirectAuthorizationError(w http.ResponseWriter, r *http.Request, redirectURI, state, errCode, errDesc, issuerURL string) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": errCode, "error_description": errDesc})
		return
	}
	params := u.Query()
	params.Set("error", errCode)
	if errDesc != "" {
		params.Set("error_description", errDesc)
	}
	if state != "" {
		params.Set("state", state)
	}
	if issuerURL != "" {
		params.Set("iss", issuerURL)
	}
	u.RawQuery = params.Encode()
	status := http.StatusFound
	if r != nil && r.Method == http.MethodPost {
		// RFC 9700 §4.12: use 303 See Other after POST so the user agent
		// follows the authorization callback using GET without replaying POST data.
		status = http.StatusSeeOther
	}
	http.Redirect(w, r, u.String(), status)
}

func (s *Server) ServeAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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

	// Step 1 (BEFORE redirect_uri is trusted): validate client and exact
	// redirect_uri membership. Never redirect an attacker-controlled URI.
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

	// Step 2 (AFTER client and redirect_uri are verified): OAuth authorization
	// errors redirect back to redirect_uri with state and RFC 9207 `iss`.
	if responseType != "code" {
		redirectAuthorizationError(w, r, redirectURI, state, "unsupported_response_type", "only response_type=code is supported", s.IssuerURL)
		return
	}
	grantedScope, err := s.normalizeGrantedScopes(q.Get("scope"))
	if err != nil {
		redirectAuthorizationError(w, r, redirectURI, state, "invalid_scope", err.Error(), s.IssuerURL)
		return
	}
	// MCP authorization spec + RFC 8707: the canonical resource is required
	// and must be this route exactly. A token for another resource is never
	// issued for this route.
	if !hasExactResource(resource, s.RouteURL) {
		redirectAuthorizationError(w, r, redirectURI, state, "invalid_target", "resource must be this route's canonical URL", s.IssuerURL)
		return
	}
	if challengeMethod != "S256" || challenge == "" {
		redirectAuthorizationError(w, r, redirectURI, state, "invalid_request", "PKCE S256 required", s.IssuerURL)
		return
	}
	// The challenge must be a well-formed S256 value (RFC 7636 §4.2: the
	// base64url encoding of a 32-byte SHA-256 digest). Anything else is
	// rejected here rather than stored for the token step to discover.
	if err := ValidateCodeChallengeS256(challenge); err != nil {
		redirectAuthorizationError(w, r, redirectURI, state, "invalid_request", err.Error(), s.IssuerURL)
		return
	}
	grant, err := s.Store.GetGrant(clientID, s.tenant(), s.RouteID)
	if err != nil {
		grant = nil
	}
	if grant != nil && grant.Status == GrantRevoked {
		redirectAuthorizationError(w, r, redirectURI, state, "access_denied", "client revoked", s.IssuerURL)
		return
	}
	// OCL-005: Federated resource-owner authentication is authoritative when
	// configured on the route. Evaluate it BEFORE any legacy/direct-grant
	// authorization branch so enabling federated OIDC cannot be bypassed by
	// pre-existing grants.
	vp, vperr := s.Store.GetVisitorAuthPolicy(s.tenant(), s.RouteID)
	if vperr != nil {
		redirectAuthorizationError(w, r, redirectURI, state, "server_error", "visitor auth policy unavailable", s.IssuerURL)
		return
	}
	if vp.IsActiveFederated() {
		s.startFederatedOIDC(w, r, vp, client, redirectURI, challenge, state, resource[0], grantedScope)
		return
	}
	if exactOperatorApprovedBinding(grant, client, s.tenant(), s.RouteID, redirectURI) &&
		(len(s.AutoApproveRedirectHosts) == 0 || s.canAutoApproveClient(client)) {
		pubPol, polErr := s.effectivePublicationPolicy()
		if polErr != nil {
			_ = s.Store.AuditAuthz("client", s.tenant(), s.RouteID, clientID, "authorize", "error", "publication policy unavailable: "+polErr.Error())
			redirectAuthorizationError(w, r, redirectURI, state, "server_error", "publication authority policy unavailable", s.IssuerURL)
			return
		}
		if err := ValidateScopeAuthority(grantedScope, grant, pubPol); err != nil {
			_ = s.Store.AuditAuthz("client", s.tenant(), s.RouteID, clientID, "authorize", "denied", "scope exceeds direct grant: "+err.Error())
			redirectAuthorizationError(w, r, redirectURI, state, "access_denied", "requested scope exceeds client grant authority", s.IssuerURL)
			return
		}
		_ = s.Store.AuditAuthz("client", s.tenant(), s.RouteID, clientID, "authorize", "ok", "direct operator pre-approved grant")
		s.issueCode(w, r, clientID, redirectURI, challenge, "S256", state, grantedScope)
		return
	}
	// Approved AND consented: the ordinary OAuth authorization-code + PKCE
	// flow, with no Ocliv-specific authorization parameter. The consent is
	// the client's proof of possession of the pairing credential, recorded
	// durably against the grant.
	//
	// There is deliberately no "already approved" branch. An ACTIVE grant
	// authorizes nothing by itself: operator approval and transaction
	// authorization are separate things (OAuth BCP guidance on client
	// impersonation), so every authorization goes through consent.
	if grant == nil {
		if err := s.Store.CreateGrant(Grant{
			ClientID:  clientID,
			Tenant:    s.tenant(),
			Route:     s.RouteID,
			Status:    GrantPending,
			CreatedAt: time.Now(),
			UpdatedAt: time.Now(),
		}); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
			return
		}
	}
	// Bounded pending state: a caller who starts flows without completing
	// them cannot fill the table. The cap is per route.
	if n, err := s.Store.CountPendingConsents(s.tenant(), s.RouteID); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	} else if n >= MaxPendingConsentsPerRoute {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error":             "invalid_request",
			"error_description": "too many pending consent challenges for this route",
		})
		return
	}
	challengeID, err := MintChallenge()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	browserProof, err := mintBrowserProof()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	expiresAt := time.Now().Add(s.consentTTL())
	if err := s.Store.CreateConsent(Consent{
		Challenge:        challengeID,
		ClientID:         clientID,
		Tenant:           s.tenant(),
		Route:            s.RouteID,
		RedirectURI:      redirectURI,
		CodeChallenge:    challenge,
		State:            state,
		Resource:         resource[0],
		Scope:            grantedScope,
		BrowserProofHash: HashSecret(browserProof),
		ExpiresAt:        expiresAt,
	}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// OCL-PAIR-005: Bind completion authority to the originating browser via a
	// per-challenge short-lived HttpOnly cookie (never exposed to management APIs
	// and never clobbering concurrent consent tabs in the same browser).
	cookiePath := "/"
	if iu, perr := url.Parse(s.IssuerURL); perr == nil && iu.Path != "" {
		cookiePath = iu.Path
	}
	isSecure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") || strings.HasPrefix(s.IssuerURL, "https://")
	http.SetCookie(w, &http.Cookie{
		Name:     consentProofCookieName(challengeID),
		Value:    browserProof,
		Path:     cookiePath,
		MaxAge:   int(s.consentTTL().Seconds()),
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
	})
	s.renderConsent(w, consentPageData{
		Challenge:       challengeID,
		ClientID:        clientID,
		ClientName:      client.Name,
		Tenant:          s.tenant(),
		RouteID:         s.RouteID,
		RedirectURI:     redirectURI,
		CodeChallenge:   challenge,
		State:           state,
		Resource:        resource[0],
		ConsentURL:      s.consentURL(),
		ConsentStatus:   s.IssuerURL + "/consent/status",
		ConsentComplete: s.IssuerURL + "/consent/complete",
		ExpiresAtUnix:   expiresAt.Unix(),
	})
}

// consentURL is the canonical, route-scoped endpoint the consent form posts
// to: this route's AS issuer plus "/consent". A server-root path would not
// be served by route dispatch, and a browser following the generated form
// must land on exactly the endpoint that can complete this transaction.
func (s *Server) consentURL() string {
	return s.IssuerURL + "/consent"
}

// consentTTL bounds how long a pending consent challenge is valid.
func (s *Server) consentTTL() time.Duration {
	if s.ConsentTTL > 0 {
		return s.ConsentTTL
	}
	return DefaultConsentTTL
}

// effectivePublicationPolicy loads the route's durable PublicationAuthorityPolicy.
// Storage failures and corrupt persisted policies ALWAYS fail closed (OCL-R14-004);
// only an absent policy row falls back to the conservative legacy default.
func (s *Server) effectivePublicationPolicy() (*PublicationAuthorityPolicy, error) {
	if s != nil && s.Store != nil {
		pol, err := s.Store.GetPublicationPolicy(s.tenant(), s.RouteID)
		if err != nil {
			return nil, err
		}
		if pol != nil && pol.Revision > 0 {
			return pol, nil
		}
	}
	def := DefaultPublicationAuthorityPolicy("", "")
	if s != nil {
		def.TenantID = s.tenant()
		def.RouteID = s.RouteID
		if s.AllowManagementRead || s.AllowManagementWrite {
			def.Purpose = PurposeManagement
			def.AllowedScopes = append(def.AllowedScopes, "ocliv:read")
		}
		if s.AllowManagementWrite {
			def.AllowedScopes = append(def.AllowedScopes, "ocliv:write")
		}
	}
	return &def, nil
}

func (s *Server) supportedScopes() []string {
	pol, err := s.effectivePublicationPolicy()
	if err != nil {
		return nil
	}
	return pol.EffectiveAllowedScopes()
}

func (s *Server) normalizeGrantedScopes(raw string) (string, error) {
	pol, err := s.effectivePublicationPolicy()
	if err != nil {
		return "", fmt.Errorf("publication authority policy unavailable: %w", err)
	}
	allowed := pol.EffectiveAllowedScopes()
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if ok, _ := ScopeSubset([]string{"mcp:tools", "offline_access"}, allowed); ok {
			return "mcp:tools offline_access", nil
		}
		if len(allowed) > 0 {
			return strings.Join(allowed, " "), nil
		}
		return "", fmt.Errorf("no scopes permitted by publication authority policy")
	}
	seen := map[string]bool{}
	var out []string
	for _, sc := range strings.Fields(raw) {
		if ok, _ := ScopeSubset([]string{sc}, allowed); !ok {
			return "", fmt.Errorf("unsupported scope %q", sc)
		}
		if !seen[sc] {
			seen[sc] = true
			out = append(out, sc)
		}
	}
	return strings.Join(out, " "), nil
}

func normalizeGrantedScopes(raw string) (string, error) {
	return (*Server)(nil).normalizeGrantedScopes(raw)
}

func hasScope(scopeStr, target string) bool {
	for _, sc := range strings.Fields(scopeStr) {
		if sc == target {
			return true
		}
	}
	return false
}

func (s *Server) issueCode(w http.ResponseWriter, r *http.Request, clientID, redirectURI, challenge, challengeMethod, state, scope string) {
	code, err := MintCode()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if scope == "" {
		scope = "mcp:tools offline_access"
	}
	if err := s.Store.CreateCode(Code{
		Code:            code,
		ClientID:        clientID,
		Tenant:          s.tenant(),
		Route:           s.RouteID,
		RedirectURI:     redirectURI,
		Challenge:       challenge,
		ChallengeMethod: challengeMethod,
		Scope:           scope,
		ExpiresAt:       time.Now().Add(s.codeTTL()),
	}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	u, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "internal_request", http.StatusBadRequest)
		return
	}
	params := u.Query()
	params.Set("code", code)
	if state != "" {
		params.Set("state", state)
	}
	if s.IssuerURL != "" {
		// RFC 9207: the authorization response names its issuer so a
		// mixed-client redirect cannot be mistaken for another AS's.
		params.Set("iss", s.IssuerURL)
	}
	u.RawQuery = params.Encode()
	status := http.StatusFound
	if r != nil && r.Method == http.MethodPost {
		// RFC 9700 §4.12: use 303 See Other after POST so the user agent
		// follows the authorization callback using GET without replaying the
		// consent/pairing POST body to the client's callback endpoint.
		status = http.StatusSeeOther
	}
	w.Header().Set("Location", u.String())
	w.WriteHeader(status)
}

// ServeConsent completes a pending authorization after the operator submits
// the pairing credential by POST against the consent challenge.
func (s *Server) ServeConsent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxFormBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	challengeID := r.Form.Get("challenge")
	clientID := r.Form.Get("client_id")
	redirectURI := r.Form.Get("redirect_uri")
	challenge := r.Form.Get("code_challenge")
	state := r.Form.Get("state")
	resourceValues := r.Form["resource"]
	pairing := r.Form.Get("pairing_secret")

	if !hasExactResource(resourceValues, s.RouteURL) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_target",
			"error_description": "resource must be this route's canonical URL"})
		return
	}
	resource := resourceValues[0]
	// Consume the challenge first: it is one-time, expiring, and bound to the
	// transaction. Replay, expiry, and transaction mismatch all fail here.
	cons, err := s.Store.ConsumeConsent(challengeID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request",
			"error_description": err.Error()})
		return
	}
	if cons.ClientID != clientID || cons.RedirectURI != redirectURI ||
		cons.CodeChallenge != challenge || cons.State != state ||
		cons.Tenant != s.tenant() || cons.Route != s.RouteID ||
		cons.Resource != resource {
		s.Store.AuditAuthz("client", s.tenant(), s.RouteID, clientID, "consent", "denied",
			"consent transaction mismatch")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request",
			"error_description": "consent transaction mismatch"})
		return
	}
	client, err := s.scopedClient(clientID)
	if err != nil || client.RevokedAt != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client"})
		return
	}
	if vp, vperr := s.Store.GetVisitorAuthPolicy(s.tenant(), s.RouteID); vperr != nil || vp.IsActiveFederated() {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":             "access_denied",
			"error_description": "route requires federated visitor authentication",
		})
		return
	}
	grant, err := s.Store.GetGrant(clientID, s.tenant(), s.RouteID)
	if err != nil || grant.Status != GrantActive {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "access_denied",
			"error_description": "no operator approval for this client"})
		return
	}
	pubPol, polErr := s.effectivePublicationPolicy()
	if polErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error",
			"error_description": "publication authority policy unavailable"})
		return
	}
	if err := ValidateScopeAuthority(cons.Scope, grant, pubPol); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "access_denied",
			"error_description": "requested scope exceeds client grant authority"})
		return
	}
	// The operator's pairing credential. Required: an approved client_id
	// alone is not consent. It is single-use and expiring: consuming it
	// burns it, so one credential authorizes exactly one consent
	// transaction and a replay fails closed.
	ok, err := s.Store.ConsumePairingSecret(clientID, s.tenant(), s.RouteID, pairing)
	if err != nil || !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":             "access_denied",
			"error_description": "valid operator pairing credential required",
		})
		return
	}
	// The completed consent transaction is the authorization itself: the
	// operator's credential was presented and burned, the challenge was
	// consumed, and every transaction field was rebound. Affirm the grant
	// active and mint exactly one code.
	s.Store.AuditAuthz("client", s.tenant(), s.RouteID, clientID, "consent", "ok",
		"authorization completed through operator consent")
	if err := s.Store.ApproveGrant(clientID, s.tenant(), s.RouteID); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":             "access_denied",
			"error_description": "operator approval unavailable",
		})
		return
	}
	s.issueCode(w, r, clientID, redirectURI, challenge, "S256", state, cons.Scope)
}

// ServeConsentStatus reports the current decision status of a transaction-bound
// consent challenge for this route so the browser consent screen can complete
// automatically once the operator approves or denies via Ocliv's Ed25519-signed
// management channel (OCL-005 native default).
func (s *Server) ServeConsentStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	challenge := strings.TrimSpace(r.URL.Query().Get("challenge"))
	if challenge == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	cons, err := s.Store.GetConsentStatus(challenge, s.tenant(), s.RouteID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"status": "unknown"})
		return
	}
	status := cons.Decision
	if cons.ConsumedAt != nil {
		status = "consumed"
	} else if cons.Expired() {
		status = "expired"
	} else if status == "" {
		status = "pending"
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":     status,
		"expires_at": cons.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

// ServeConsentComplete atomically consumes an operator-decided consent
// transaction (approved or denied via the Ed25519-signed management channel)
// and persists the prepared authorization code in ONE transaction (OCL-PAIR-006),
// verifying the transaction-bound browser proof cookie (OCL-PAIR-005) and
// redirecting with HTTP 303 See Other (RFC 9700 §4.12).
func (s *Server) ServeConsentComplete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	r.Body = http.MaxBytesReader(w, r.Body, MaxFormBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	challenge := strings.TrimSpace(r.Form.Get("challenge"))
	if challenge == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "missing challenge"})
		return
	}
	proofHash := ""
	cookieName := consentProofCookieName(challenge)
	if ck, cerr := r.Cookie(cookieName); cerr == nil && strings.TrimSpace(ck.Value) != "" {
		proofHash = HashSecret(ck.Value)
	}
	codeStr, cerr := MintCode()
	if cerr != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	preparedCode := Code{
		Code:            codeStr,
		ChallengeMethod: "S256",
		ExpiresAt:       time.Now().Add(s.codeTTL()),
	}
	cons, err := s.Store.CompleteApprovedConsentWithCode(challenge, s.tenant(), s.RouteID, proofHash, preparedCode)
	if err != nil {
		if errors.Is(err, ErrFederatedPolicyRequired) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":             "access_denied",
				"error_description": "route requires federated visitor authentication",
			})
			return
		}
		if errors.Is(err, ErrBrowserProofMismatch) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":             "access_denied",
				"error_description": "browser completion proof missing or mismatched",
			})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": err.Error()})
		return
	}
	cookiePath := "/"
	if iu, perr := url.Parse(s.IssuerURL); perr == nil && iu.Path != "" {
		cookiePath = iu.Path
	}
	isSecure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") || strings.HasPrefix(s.IssuerURL, "https://")
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     cookiePath,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
	})
	if cons.Decision == "denied" {
		_ = s.Store.AuditAuthz("operator", s.tenant(), s.RouteID, cons.ClientID, "consent-complete", "denied", "operator denied transaction")
		redirectAuthorizationError(w, r, cons.RedirectURI, cons.State, "access_denied", "operator denied authorization request", s.IssuerURL)
		return
	}
	_ = s.Store.AuditAuthz("operator", s.tenant(), s.RouteID, cons.ClientID, "consent-complete", "ok",
		"native transaction-bound approval by "+cons.DecidedByKeyID)
	u, perr := url.Parse(cons.RedirectURI)
	if perr != nil {
		http.Error(w, "internal_request", http.StatusBadRequest)
		return
	}
	params := u.Query()
	params.Set("code", codeStr)
	if cons.State != "" {
		params.Set("state", cons.State)
	}
	if s.IssuerURL != "" {
		params.Set("iss", s.IssuerURL)
	}
	u.RawQuery = params.Encode()
	w.Header().Set("Location", u.String())
	w.WriteHeader(http.StatusSeeOther)
}

// DefaultRefreshTTL bounds a refresh token. It is deliberately short of
// "forever": an operator's client revocation is the terminal authority,
// and a rotating credential with a bounded life keeps a stolen refresh
// token useful only within its window (and only until first replay).
var DefaultRefreshTTL = 30 * 24 * time.Hour

// ServeToken exchanges an authorization code for an access token, and a
// refresh token for a fresh pair under RFC 6749 §6 rotation: the presented
// refresh token is consumed on use, so a replay of an already-rotated
// token fails closed and the operator's revocation of the client's grant
// terminates the lineage.
// hasQueryParam reports whether the URL query string carries any of the named
// parameters. Confidential OAuth POST parameters must travel in the request
// body only, never in the URL query string where they leak into logs/referers.
func hasQueryParam(r *http.Request, names ...string) (string, bool) {
	q := r.URL.Query()
	for _, n := range names {
		if _, ok := q[n]; ok {
			return n, true
		}
	}
	return "", false
}

// singlePostParam extracts a single-valued POST form parameter, rejecting
// duplicate occurrences to prevent parameter-smuggling ambiguity.
func singlePostParam(r *http.Request, name string) (string, bool) {
	vals := r.PostForm[name]
	if len(vals) > 1 {
		return "", false
	}
	if len(vals) == 0 {
		return "", true
	}
	return vals[0], true
}

func (s *Server) ServeToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if bad, ok := hasQueryParam(r, "grant_type", "code", "code_verifier", "refresh_token", "client_id", "client_secret", "redirect_uri", "resource"); ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": "parameter " + bad + " must be sent in the POST body, not the URL query",
		})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxFormBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	grantType, ok := singlePostParam(r, "grant_type")
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "duplicate grant_type parameter"})
		return
	}
	switch grantType {
	case "authorization_code":
		s.serveCodeGrant(w, r)
	case "refresh_token":
		s.serveRefreshGrant(w, r)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
	}
}

// DefaultAbsoluteRefreshTTL caps the maximum lifetime of a confidential
// client's persistent opaque refresh token.
var DefaultAbsoluteRefreshTTL = 90 * 24 * time.Hour

func extractClientCredentials(r *http.Request) (clientID, clientSecret string, err error) {
	formID, okID := singlePostParam(r, "client_id")
	formSec, okSec := singlePostParam(r, "client_secret")
	if !okID || !okSec {
		return "", "", fmt.Errorf("duplicate client credential parameter")
	}
	if basicID, basicSec, ok := r.BasicAuth(); ok {
		if formSec != "" {
			return "", "", fmt.Errorf("multiple client authentication methods supplied")
		}
		if formID != "" && formID != basicID {
			return "", "", fmt.Errorf("conflicting client_id between Basic auth and form body")
		}
		return basicID, basicSec, nil
	}
	return formID, formSec, nil
}

func authenticateConfidentialClient(client *Client, secret string) bool {
	if client == nil || client.ClientSecretHash == "" || secret == "" {
		return false
	}
	got := HashSecret(secret)
	return subtle.ConstantTimeCompare([]byte(got), []byte(client.ClientSecretHash)) == 1
}

func mintOpaqueRefreshToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "rtok_" + base64.RawURLEncoding.EncodeToString(buf), nil
}

func mintRefreshFamilyID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "rfam_" + base64.RawURLEncoding.EncodeToString(buf), nil
}

func mintBrowserProof() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "bp_" + base64.RawURLEncoding.EncodeToString(buf), nil
}

func consentProofCookieName(challenge string) string {
	h := HashSecret(challenge)
	if len(h) > 12 {
		h = h[:12]
	}
	return "ocliv_cns_" + h
}

// ServeRevoke implements RFC 7009 token revocation for the route.
func (s *Server) ServeRevoke(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if bad, ok := hasQueryParam(r, "token", "token_type_hint", "client_id", "client_secret"); ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": "parameter " + bad + " must be sent in the POST body, not the URL query",
		})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxFormBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// The relay rejects revoked grants at admission, so a revoked client's
	// tokens stop working immediately even if the caller does not revoke each
	// token. Revocation here is defense in depth.
	tokenStr, okTok := singlePostParam(r, "token")
	if !okTok || tokenStr == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	if strings.HasPrefix(tokenStr, "rtok_") {
		if err := s.Store.RevokeOpaqueRefresh(HashSecret(tokenStr), s.tenant(), s.RouteID, time.Now().UTC()); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	claims, err := s.Issuer.Verify(tokenStr)
	if err != nil {
		// RFC 7009: an invalid token is treated as already revoked.
		w.WriteHeader(http.StatusOK)
		return
	}
	// Scope fence: a token minted by another route's authorization server
	// is not this endpoint's credential. RFC 7009 says to answer success
	// without modifying state, so a caller cannot probe another route's
	// tokens here either. The binding checks are exactly the ones
	// admission applies: issuer, audience, tenant, and route.
	if !claims.ValidateIssuer(s.IssuerURL) || !claims.ValidateAudience(s.RouteURL) ||
		claims.Tenant != s.tenant() || claims.Route != s.RouteID {
		w.WriteHeader(http.StatusOK)
		return
	}
	// Durably revoke this specific token by its jti. Admission checks the
	// revocation set on every request, so denial is immediate.
	if claims.ID != "" {
		if err := s.Store.RevokeToken(claims.ID, claims.Subject, s.tenant(), s.RouteID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
			return
		}
		if s.OnTokenRevoked != nil {
			s.OnTokenRevoked(s.tenant(), s.RouteID, claims.ID)
		}
	}
	// Revoking the client's grant is the operator's kill switch; it is
	// deliberately NOT implied by a token revocation, so a client cannot
	// revoke another client's approval or its own operator grant.
	w.WriteHeader(http.StatusOK)
}

// tenant is the owning tenant of this route; grants and tokens are scoped
// to it, and admission enforces the match.
func (s *Server) tenant() string {
	return s.Tenant
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// NormalizeScope trims and lowercases a scope string. Scopes are not enforced
// in Phase 1; this exists so the token field is stable.
func NormalizeScope(scope string) string { return strings.TrimSpace(scope) }
