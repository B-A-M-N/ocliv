package authz

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// DiagnosticProbeSubject is the reserved subject for short-lived, single-route
// internally managed diagnostic verification tokens minted only by the relay's
// Ed25519-signed publisher management API. Diagnostic tokens never create
// persistent visitor grants and are always tagged synthetic in host observations.
const DiagnosticProbeSubject = "ocliv-diagnostic-probe"

// CredentialKind names which verifier admitted a presented bearer credential
// (OCL-AGENT-004). Dispatch is unambiguous: a recognized agent key format
// goes to the agent credential verifier and never falls back to OAuth token
// verification, and vice versa.
type CredentialKind string

const (
	CredentialOAuth      CredentialKind = "oauth"
	CredentialAgent      CredentialKind = "agent"
	CredentialDiagnostic CredentialKind = "diagnostic"
)

// VerifiedPrincipal is the verified identity and effective authority of an
// admitted managed request, independent of the underlying credential
// mechanism (OAuth JWT bearer, agent API key, or diagnostic token).
type VerifiedPrincipal struct {
	Kind         CredentialKind
	Subject      string
	CredentialID string
	TenantID     string
	RouteID      string
	Scopes       []string
	ExpiresAt    time.Time
}

// ResourceIdentity identifies the managed publication a request targets.
type ResourceIdentity struct {
	TenantID string
	RouteID  string
	// ResourceURL / IssuerURL are the canonical per-route OAuth identities
	// (already adjusted for enrollment aliases by the caller).
	ResourceURL string
	IssuerURL   string
}

// AuthorizePrincipal is the unified managed-ingress admission method
// (OCL-AGENT-004). Dispatch is unambiguous: a bearer with the agent key
// format goes to the agent credential verifier and, on any failure, is
// DENIED — never fallen back to the OAuth verifier; everything else goes to
// the existing OAuth JWT verification path (AuthorizeClaims), which also
// admits diagnostic tokens.
func (a *Authorizer) AuthorizePrincipal(r *http.Request, resource ResourceIdentity) (*VerifiedPrincipal, error) {
	bearer, err := BearerFromRequest(r)
	if err != nil {
		return nil, err
	}
	if IsAgentKeyFormat(bearer) {
		return a.authorizeAgentPrincipal(bearer, resource)
	}
	claims, err := a.AuthorizeClaims(r, resource.ResourceURL, resource.IssuerURL, resource.TenantID, resource.RouteID)
	if err != nil {
		return nil, err
	}
	kind := CredentialOAuth
	if claims.TokenType == "diagnostic" {
		kind = CredentialDiagnostic
	}
	var exp time.Time
	if claims.ExpiresAt != nil {
		exp = claims.ExpiresAt.Time
	}
	return &VerifiedPrincipal{
		Kind:         kind,
		Subject:      claims.Subject,
		CredentialID: claims.ID,
		TenantID:     resource.TenantID,
		RouteID:      resource.RouteID,
		Scopes:       strings.Fields(claims.Scope),
		ExpiresAt:    exp,
	}, nil
}

// authorizeAgentPrincipal verifies an agent API key against the exact
// (tenant, route) and returns the verified principal. Agent keys are
// rejected on private OAuth enrollment aliases: their destination is the
// canonical service URL.
func (a *Authorizer) authorizeAgentPrincipal(bearer string, resource ResourceIdentity) (*VerifiedPrincipal, error) {
	cred, err := a.store.ValidateAgentCredential(bearer, resource.TenantID, resource.RouteID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	// ValidateAgentCredential has already enforced the complete scope
	// authority predicate (OCL-R28-003): the effective credential authority
	// is exactly AgentAccessScope, never the grant's raw stored scope list.
	return &VerifiedPrincipal{
		Kind:         CredentialAgent,
		Subject:      cred.ClientID,
		CredentialID: cred.ID,
		TenantID:     resource.TenantID,
		RouteID:      resource.RouteID,
		Scopes:       []string{AgentAccessScope},
		ExpiresAt:    cred.ExpiresAt,
	}, nil
}

// ValidateVerifiedPrincipalLive is the single credential-aware live-principal
// predicate (OCL-R28-004), reused by initial managed admission,
// post-registration stream validation, and policy-driven stream invalidation.
// For agent principals it revalidates the complete underlying authority —
// credential record, client mode/status/binding, grant status/provenance,
// effective scope, and live publication scope policy — not merely the
// credential row. OAuth token-revocation checks stay in the OAuth branch and
// an agent credential ID is never treated as an OAuth JTI.
func ValidateVerifiedPrincipalLive(st Store, principal VerifiedPrincipal, now time.Time) error {
	if st == nil {
		return fmt.Errorf("authz: missing store")
	}
	if principal.TenantID == "" || principal.RouteID == "" || principal.Subject == "" {
		return fmt.Errorf("authz: incomplete principal identity")
	}
	switch principal.Kind {
	case CredentialAgent:
		if principal.CredentialID == "" {
			return fmt.Errorf("authz: agent principal without credential id")
		}
		cred, err := st.GetAgentCredential(principal.CredentialID, principal.TenantID, principal.RouteID)
		if err != nil || cred == nil {
			return fmt.Errorf("authz: agent credential %q unknown: %w", principal.CredentialID, err)
		}
		// Subject binding: the credential must belong to the principal's
		// client identity (OCL-R28-004).
		if cred.ClientID != principal.Subject {
			return fmt.Errorf("authz: agent credential %q subject mismatch", principal.CredentialID)
		}
		if cred.Revoked() {
			return ErrAgentCredentialRevoked
		}
		if cred.Expired(now) {
			return ErrAgentCredentialExpired
		}
		client, err := st.GetClient(principal.Subject)
		if err != nil || client == nil || client.RevokedAt != nil {
			return fmt.Errorf("authz: agent client %q is revoked or unknown", principal.Subject)
		}
		if client.ClientMode != ClientModeAgent {
			return fmt.Errorf("authz: client %q is not an agent identity", principal.Subject)
		}
		if client.Tenant != principal.TenantID || client.Route != principal.RouteID {
			return fmt.Errorf("authz: agent client %q binding mismatch", principal.Subject)
		}
		grant, err := st.GetGrant(principal.Subject, principal.TenantID, principal.RouteID)
		if err != nil {
			return fmt.Errorf("authz: no grant for agent client %q: %w", principal.Subject, err)
		}
		if grant.Status != GrantActive {
			return fmt.Errorf("authz: agent grant is %q", grant.Status)
		}
		if grant.Provenance.Method != GrantMethodAgentCredential {
			return fmt.Errorf("authz: grant provenance %q is not an agent credential grant", grant.Provenance.Method)
		}
		if err := validateGrantPolicyLive(st, grant, principal.TenantID, principal.RouteID); err != nil {
			return fmt.Errorf("authz: agent client %q denied: %w", principal.Subject, err)
		}
		pubPol, err := st.GetPublicationPolicy(principal.TenantID, principal.RouteID)
		if err != nil {
			return fmt.Errorf("authz: publication policy check: %w", err)
		}
		if err := ValidateScopeAuthority(AgentAccessScope, grant, pubPol); err != nil {
			return fmt.Errorf("authz: agent client %q scope authority denied: %w", principal.Subject, err)
		}
		return nil
	case CredentialOAuth, CredentialDiagnostic:
		// Keep the existing OAuth predicate: client/grant/policy live checks
		// plus token-revocation via the OAuth JTI (never the agent
		// credential ID).
		tokenScope := strings.Join(principal.Scopes, " ")
		return ValidateLivePrincipalWithScopes(st, principal.Subject, principal.TenantID, principal.RouteID, principal.CredentialID, tokenScope)
	default:
		return fmt.Errorf("authz: unknown credential kind %q", principal.Kind)
	}
}

// Authorizer validates a presented bearer token against one route.
type Authorizer struct {
	issuer *Issuer
	store  Store
}

// NewAuthorizer builds an authorizer over the relay's issuer and store.
func NewAuthorizer(issuer *Issuer, store Store) *Authorizer {
	return &Authorizer{issuer: issuer, store: store}
}

// Authorize checks a presented bearer token for a request to the given route.
//
// It enforces, in order: token present, signature valid, issuer exact match,
// audience exact match (RFC 8707), tenant match, route match, grant active.
// Any failure returns an error; the caller must deny the request.
func (a *Authorizer) Authorize(r *http.Request, routeURL, issuerURL, tenant, routeID string) error {
	_, err := a.AuthorizeClaims(r, routeURL, issuerURL, tenant, routeID)
	return err
}

// AuthorizeClaims is Authorize and additionally returns the verified claims,
// so the caller can attribute the request to a client.
func (a *Authorizer) AuthorizeClaims(r *http.Request, routeURL, issuerURL, tenant, routeID string) (*Claims, error) {
	token, err := BearerFromRequest(r)
	if err != nil {
		return nil, err
	}
	claims, err := a.issuer.Verify(token)
	if err != nil {
		return nil, fmt.Errorf("authz: %w", err)
	}
	if !claims.ValidateIssuer(issuerURL) {
		return nil, fmt.Errorf("authz: issuer mismatch: got %q want %q", claims.Issuer, issuerURL)
	}
	// Credential-kind separation: a refresh token is only ever valid at
	// the token endpoint's refresh grant. Presenting one at the tool
	// path would trade a long-lived renewal credential for route access,
	// so it is refused here. An access token (unset typ, including
	// legacy tokens minted before the field existed) is unaffected.
	// Short-lived "diagnostic" tokens are permitted ONLY for the reserved
	// DiagnosticProbeSubject with a bounded lifetime (<= 2m).
	isDiagnostic := false
	if claims.TokenType == "diagnostic" {
		if claims.Subject != DiagnosticProbeSubject || claims.IssuedAt == nil || claims.ExpiresAt == nil || claims.ExpiresAt.Sub(claims.IssuedAt.Time) > 2*time.Minute {
			return nil, fmt.Errorf("authz: invalid diagnostic token bounds")
		}
		isDiagnostic = true
	} else if claims.TokenType != "" && claims.TokenType != "access" {
		return nil, fmt.Errorf("authz: %s tokens are not valid for route access", claims.TokenType)
	}
	if !claims.ValidateAudience(routeURL) {
		return nil, fmt.Errorf("authz: audience mismatch for route %q", routeURL)
	}
	if tenant != "" && claims.Tenant != tenant {
		return nil, fmt.Errorf("authz: tenant mismatch: got %q want %q", claims.Tenant, tenant)
	}
	if routeID != "" && claims.Route != routeID {
		return nil, fmt.Errorf("authz: route mismatch: got %q want %q", claims.Route, routeID)
	}
	if !isDiagnostic {
		// Publication-level boundary: the client must hold an ACTIVE grant for
		// this tenant + route, and any bound trust policy or federated visitor
		// auth policy/subject must remain active. Revocation is checked here on
		// every request (OCL-005, OCL-006).
		grant, err := a.store.GetGrant(claims.Subject, tenant, routeID)
		if err != nil {
			return nil, fmt.Errorf("authz: no grant for client %q: %w", claims.Subject, err)
		}
		if err := validateGrantPolicyLive(a.store, grant, tenant, routeID); err != nil {
			return nil, fmt.Errorf("authz: client %q denied: %w", claims.Subject, err)
		}
		pubPol, pErr := a.store.GetPublicationPolicy(tenant, routeID)
		if pErr != nil {
			return nil, fmt.Errorf("authz: publication policy check: %w", pErr)
		}
		if err := ValidateScopeAuthority(claims.Scope, grant, pubPol); err != nil {
			return nil, fmt.Errorf("authz: token scope denied for client %q: %w", claims.Subject, err)
		}
		// Client-level revocation: a revoked client's existing tokens stop at
		// admission, not just at the next token exchange. The registration
		// must also belong to this route: a client_id minted through another
		// authorization server is not an identity here. Legacy rows with no
		// stored identity are unbound and fail closed.
		client, cerr := a.store.GetClient(claims.Subject)
		if cerr != nil || client.RevokedAt != nil {
			return nil, fmt.Errorf("authz: client %q is revoked", claims.Subject)
		}
		if client.Tenant == "" || client.Route == "" {
			return nil, fmt.Errorf("authz: client %q has no route registration scope", claims.Subject)
		}
		if client.Tenant != tenant {
			return nil, fmt.Errorf("authz: client %q is registered for tenant %q, not tenant %q",
				claims.Subject, client.Tenant, tenant)
		}
		if routeID != "" && client.Route != routeID {
			return nil, fmt.Errorf("authz: client %q is registered for route %q, not route %q",
				claims.Subject, client.Route, routeID)
		}
	}
	// Every managed token must carry a jti. A token without one cannot be
	// individually revoked, so it is refused rather than admitted.
	if claims.ID == "" {
		return nil, fmt.Errorf("authz: token has no jti; refusing unmanaged token")
	}
	if !hasScope(claims.Scope, "mcp:tools") && !hasScope(claims.Scope, "ocliv:read") && !hasScope(claims.Scope, "ocliv:write") {
		return nil, fmt.Errorf("authz: token lacks required tool or management scope")
	}
	// Token-specific revocation (RFC 7009), scoped to this tenant + route.
	// Checked on every request so a revoked token is denied immediately.
	revoked, err := a.store.IsTokenRevoked(claims.ID, tenant, routeID)
	if err != nil {
		return nil, fmt.Errorf("authz: revocation check: %w", err)
	}
	if revoked {
		return nil, fmt.Errorf("authz: token %q is revoked", claims.ID)
	}
	return claims, nil
}

// ValidateLivePrincipal re-evaluates the complete live authorization predicate
// (grant active + trust/visitor policy live + client active & route-bound +
// token unrevoked) for an already-admitted managed principal.
func ValidateLivePrincipal(st Store, clientID, tenant, routeID, tokenID string) error {
	return ValidateLivePrincipalWithScopes(st, clientID, tenant, routeID, tokenID, "")
}

// ValidateLivePrincipalWithScopes re-evaluates the complete live authorization
// predicate including current grant allowed_scopes and current durable
// PublicationAuthorityPolicy (OCL-R13-003, OCL-R13-008).
func ValidateLivePrincipalWithScopes(st Store, clientID, tenant, routeID, tokenID, tokenScope string) error {
	if st == nil || clientID == "" {
		return fmt.Errorf("authz: missing store or client")
	}
	if clientID != DiagnosticProbeSubject {
		grant, err := st.GetGrant(clientID, tenant, routeID)
		if err != nil {
			return fmt.Errorf("authz: no grant for client %q: %w", clientID, err)
		}
		if err := validateGrantPolicyLive(st, grant, tenant, routeID); err != nil {
			return fmt.Errorf("authz: client %q denied: %w", clientID, err)
		}
		if strings.TrimSpace(tokenScope) != "" {
			pubPol, pErr := st.GetPublicationPolicy(tenant, routeID)
			if pErr != nil {
				return fmt.Errorf("authz: publication policy check: %w", pErr)
			}
			if err := ValidateScopeAuthority(tokenScope, grant, pubPol); err != nil {
				return fmt.Errorf("authz: scope authority invalidated for client %q: %w", clientID, err)
			}
		}
		client, cerr := st.GetClient(clientID)
		if cerr != nil || client == nil || client.RevokedAt != nil {
			return fmt.Errorf("authz: client %q is revoked", clientID)
		}
		if client.Tenant != tenant || (routeID != "" && client.Route != routeID) {
			return fmt.Errorf("authz: client %q scope mismatch", clientID)
		}
	}
	if tokenID != "" {
		rev, err := st.IsTokenRevoked(tokenID, tenant, routeID)
		if err != nil {
			return fmt.Errorf("authz: revocation check: %w", err)
		}
		if rev {
			return fmt.Errorf("authz: token %q is revoked", tokenID)
		}
	}
	return nil
}

// BearerFromRequest extracts the bearer token from the Authorization header.
// It deliberately does not accept a cookie or a query parameter: a bearer in
// the query string leaks into logs and Referer headers.
func BearerFromRequest(r *http.Request) (string, error) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", fmt.Errorf("authz: missing bearer token")
	}
	parts := strings.SplitN(h, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", fmt.Errorf("authz: malformed Authorization header")
	}
	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", fmt.Errorf("authz: empty bearer token")
	}
	return token, nil
}
