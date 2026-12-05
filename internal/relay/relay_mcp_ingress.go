// Single-host MCP ingress: path-based routes (/r/<route-id>/mcp) on one
// exact public hostname, for relays without wildcard DNS (P0-A).
//
// A route row is only a routing hint. Admission always re-checks the
// bound lease through admitRoutedLease — TTL expiry, ACTIVE status, live
// session, generation match — the single authority shared with wildcard
// host routing. Routes carry no secrets and can never create a tunnel,
// select an executable, change ports, or bypass ownership.
//
// The mount prefix is stripped only after successful admission, and the
// existing serveRouted path (visitor auth + serveProxied) handles the
// request from there: no proxy or auth implementation is cloned here.
package relay

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/lease"
	"github.com/B-A-M-N/ocliv/internal/metrics"
	"github.com/B-A-M-N/ocliv/internal/store"
)

type enrollmentCapContextKey struct{}

func withEnrollmentCap(r *http.Request, cap string) *http.Request {
	if cap == "" {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), enrollmentCapContextKey{}, cap))
}

func enrollmentCapFromContext(r *http.Request) string {
	if r == nil {
		return ""
	}
	v, _ := r.Context().Value(enrollmentCapContextKey{}).(string)
	return v
}

// Access modes binding a lease to MCP ingress policy (P0-B). They are
// stored in leases.access_mode alongside "protected"/"public" and are
// set only by explicit operator action (P1 `mcp publish --auth`); nothing
// in the tunnel ever silently upgrades a lease into or out of them, and
// resume still denies any mode change (P0-04).
const (
	// AccessModeMCPUpstreamOAuth: Ocliv visitor auth is inapplicable.
	// The application Authorization header is forwarded byte-identical
	// for validation at the upstream MCP resource server, which MUST
	// enforce issuer, audience, scope, expiry, and revocation before
	// tools/call. Ocliv credentials are neither demanded nor consulted.
	AccessModeMCPUpstreamOAuth = "mcp_upstream_oauth"
	// AccessModeMCPAnonymousFixture: no authentication barrier, for an
	// explicitly safe hard-coded read-only demonstration tool with no
	// private data only. Never bind this to a real service.
	AccessModeMCPAnonymousFixture = "mcp_anonymous_fixture"
	// AccessModeMCPManaged: the relay is the Authorization Server for this
	// route (internal/authz). The relay terminates OAuth, validates the
	// bearer at admission, and injects a relay-minted upstream identity;
	// the upstream never sees the external bearer.
	AccessModeMCPManaged = "mcp_managed_oauth"
)

// IsMCPMode reports whether an access mode is an MCP ingress policy
// rather than the generic protected/public contract.
func IsMCPMode(mode string) bool {
	return mode == AccessModeMCPUpstreamOAuth || mode == AccessModeMCPAnonymousFixture || mode == AccessModeMCPManaged
}

// mcpModeBinding enforces the exact route-profile/lease-mode pairing.
// Anything else — an OAuth route to a protected lease, a fixture route
// to an OAuth lease, any route to a public lease — is an unsupported
// deployment combination and admits nothing.
func mcpModeBinding(profile IngressProfile, mode string) bool {
	switch profile {
	case IngressMCPUpstreamOAuth:
		return mode == AccessModeMCPUpstreamOAuth
	case IngressMCPAnonymousFixture:
		return mode == AccessModeMCPAnonymousFixture
	case IngressMCPManaged:
		return mode == AccessModeMCPManaged
	default:
		return false
	}
}

// IngressProfile selects the authorization policy bound to one path
// route. The zero value is invalid by construction: an unparsed profile
// can never admit traffic.
type IngressProfile uint8

const (
	IngressInvalid IngressProfile = iota
	// IngressMCPUpstreamOAuth forwards the request (including the
	// application Authorization header) for validation at the upstream
	// MCP resource server. The relay performs no OAuth itself (P0-B).
	IngressMCPUpstreamOAuth
	// IngressMCPAnonymousFixture serves only an explicitly safe,
	// hard-coded read-only demonstration tool with no private data.
	// Never bind it to a real service (P0-B).
	IngressMCPAnonymousFixture
	// IngressMCPManaged terminates OAuth at the relay (internal/authz) for
	// an upstream that has no native OAuth. The relay validates the bearer
	// on every tool request and injects a relay-minted upstream identity.
	IngressMCPManaged
)

// Ingress profile names as stored in mcp_publications.profile. The managed
// profile is special: the relay IS the Authorization Server, so there is no
// upstream discovery to verify and no re-verification to wait for. Every
// place that clears verified_at must preserve it for managed rows.
const (
	ingressProfileUpstreamOAuth    = "upstream-oauth"
	ingressProfileAnonymousFixture = "fixture-anonymous"
	// authz.PublicationProfileManagedOAuth: the canonical managed profile;
	// relay and authz share one string (OCL-R30-004).
	ingressProfileManaged = authz.PublicationProfileManagedOAuth
)

// parseIngressProfile maps the stored profile string to its typed policy.
// Unknown values fail closed: a misconfigured row admits nothing.
func parseIngressProfile(s string) (IngressProfile, bool) {
	switch s {
	case ingressProfileUpstreamOAuth:
		return IngressMCPUpstreamOAuth, true
	case ingressProfileAnonymousFixture:
		return IngressMCPAnonymousFixture, true
	case ingressProfileManaged:
		return IngressMCPManaged, true
	default:
		return IngressInvalid, false
	}
}

// profileString is the inverse of parseIngressProfile for route creation.
func profileString(p IngressProfile) (string, bool) {
	switch p {
	case IngressMCPUpstreamOAuth:
		return ingressProfileUpstreamOAuth, true
	case IngressMCPAnonymousFixture:
		return ingressProfileAnonymousFixture, true
	case IngressMCPManaged:
		return ingressProfileManaged, true
	default:
		return "", false
	}
}

// MCPRoute is the resolved, admitted route: where to forward and under
// which authorization profile. It is built per request from the route
// row plus the live lease admission; it is never persisted as authority.
type MCPRoute struct {
	ExternalHost string
	RouteID      string
	LeaseID      string
	TargetPath   string // fixed "/mcp": the only backend path routes serve
	Profile      IngressProfile
}

// MintRouteID mints an opaque, URL-safe, non-secret routing identifier.
// Non-secret by design: knowledge of an ID alone authorizes nothing;
// the bound lease policy (P0-B) and live admission decide.
func MintRouteID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// validRouteID accepts only short opaque identifiers: 3-64 chars of
// [A-Za-z0-9_-]. Anything else — slashes, dots, percent-escapes left over
// from EscapedPath — is not a route segment.
func validRouteID(id string) bool {
	if len(id) < 3 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// routePathPrefix is the mount point stripped exactly once, after
// admission. Only the fixed backend path "/mcp" (plus an optional
// trailing slash, normalized away) is servable through a route.
const routePathPrefix = "/r/"

// parseMCPRoutePath matches escaped request paths of the exact shape
// /r/<route-id>/mcp (trailing slash tolerated). The caller must pass
// r.URL.EscapedPath(): encoded separators stay literal text and fail the
// route-ID charset instead of acting as path structure. Deeper paths,
// empty segments, and inner mount prefixes never match.
func parseMCPRoutePath(escapedPath string) (string, bool) {
	rest, ok := strings.CutPrefix(escapedPath, routePathPrefix)
	if !ok {
		return "", false
	}
	return parseRouteRest(rest, true)
}

// mcpWellKnownPrefix is the standards-correct (RFC 9728) placement for
// per-resource discovery: the well-known suffix is inserted after the
// authority, before the resource path. The upstream form is what MCP
// SDKs serve at their own root.
const mcpWellKnownPrefix = "/.well-known/oauth-protected-resource/r/"

// mcpWellKnownUpstreamPath is the only backend path a discovery request
// forwards to: the server-root well-known form, rewritten from the
// route-scoped public shape after admission.
const mcpWellKnownUpstreamPath = "/.well-known/oauth-protected-resource/mcp"

// mcpASWellKnownPrefix is the standards-correct (RFC 8414) placement for
// per-route authorization-server discovery: the well-known suffix is
// inserted after the authority, before the route-scoped path. The issuer
// for a route is https://<host>/r/<route-id>/oauth, so its metadata lives
// at /.well-known/oauth-authorization-server/r/<route-id>/oauth.
const mcpASWellKnownPrefix = "/.well-known/oauth-authorization-server/r/"

// mcpASWellKnownUpstreamPath is the only backend path an AS discovery
// request forwards to: the server-root well-known form.
const mcpASWellKnownUpstreamPath = "/.well-known/oauth-authorization-server"

// mcpOAuthRoutePrefix scopes the OAuth protocol endpoints (authorize,
// token, registration, revocation) to one admitted route. The endpoint
// names are an exact allowlist, not a path prefix open to extension.
const mcpOAuthRoutePrefix = "/oauth/"

// mcpOAuthUpstreamPrefix is the server-root form the route-scoped OAuth
// endpoints rewrite to after admission.
const mcpOAuthUpstreamPrefix = "/oauth/"

// mcpOAuthEndpoints is the exact set of upstream OAuth protocol paths a
// route may serve. Anything else under /oauth/ fails closed.
var mcpOAuthEndpoints = map[string]bool{
	"/oauth/authorize":        true,
	"/oauth/callback":         true,
	"/oauth/consent":          true,
	"/oauth/consent/status":   true,
	"/oauth/consent/complete": true,
	"/oauth/token":            true,
	"/oauth/register":         true,
	"/oauth/revoke":           true,
	"/oauth/jwks":             true,
}

// parseMCPRouteMetadataPath matches escaped request paths of the exact
// shape /.well-known/oauth-protected-resource/r/<route-id>/mcp (no
// trailing slash: discovery URLs are exact). Same EscapedPath and
// charset discipline as parseMCPRoutePath.
func parseMCPRouteMetadataPath(escapedPath string) (string, bool) {
	rest, ok := strings.CutPrefix(escapedPath, mcpWellKnownPrefix)
	if !ok {
		return "", false
	}
	return parseRouteRest(rest, false)
}

// parseRouteRest validates the <route-id>/mcp tail shared by both public
// route shapes. allowSlash tolerates the /mcp trailing slash on tool
// routes only; discovery URLs stay exact.
func parseRouteRest(rest string, allowSlash bool) (string, bool) {
	seg, after, ok := strings.Cut(rest, "/")
	if !ok {
		return "", false
	}
	if !validRouteID(seg) {
		return "", false
	}
	if after != "mcp" && !(allowSlash && after == "mcp/") {
		return "", false
	}
	return seg, true
}

// parseMCPRouteOAuthPath matches escaped request paths of the exact shape
// /r/<route-id>/oauth/<endpoint> where endpoint is one of authorize,
// token, register, or revoke. It returns the route ID and the server-root
// upstream path. Anything else under /oauth/ fails closed.
func parseMCPRouteOAuthPath(escapedPath string) (string, string, bool) {
	rest, ok := strings.CutPrefix(escapedPath, routePathPrefix)
	if !ok {
		return "", "", false
	}
	seg, after, ok := strings.Cut(rest, "/")
	if !ok || !validRouteID(seg) {
		return "", "", false
	}
	if !strings.HasPrefix(after, "oauth/") {
		return "", "", false
	}
	upstream := mcpOAuthUpstreamPrefix + strings.TrimPrefix(after, "oauth/")
	if !mcpOAuthEndpoints[upstream] {
		return "", "", false
	}
	return seg, upstream, true
}

// parseMCPRouteASMetadataPath matches escaped request paths of the exact
// shape /.well-known/oauth-authorization-server/r/<route-id>/oauth (no
// trailing slash: discovery URLs are exact). It returns the route ID and
// the server-root upstream well-known path.
func parseMCPRouteASMetadataPath(escapedPath string) (string, string, bool) {
	rest, ok := strings.CutPrefix(escapedPath, mcpASWellKnownPrefix)
	if !ok {
		return "", "", false
	}
	seg, after, ok := strings.Cut(rest, "/")
	if !ok || !validRouteID(seg) {
		return "", "", false
	}
	if after != "oauth" {
		return "", "", false
	}
	return seg, mcpASWellKnownUpstreamPath, true
}

// parseMCPRouteAppendedASMetadataPath supports clients that append
// /.well-known/oauth-authorization-server or /.well-known/openid-configuration
// to the route-scoped issuer (/r/<route-id>/oauth).
func parseMCPRouteAppendedASMetadataPath(escapedPath string) (string, string, bool) {
	rest, ok := strings.CutPrefix(escapedPath, routePathPrefix)
	if !ok {
		return "", "", false
	}
	seg, after, ok := strings.Cut(rest, "/")
	if !ok || !validRouteID(seg) {
		return "", "", false
	}
	if after != "oauth/.well-known/oauth-authorization-server" && after != "oauth/.well-known/openid-configuration" {
		return "", "", false
	}
	return seg, mcpASWellKnownUpstreamPath, true
}

// parseMCPRouteEnrollmentPath matches /r/<route-id>/mcp/e/<cap> (with optional
// trailing slash) for owner-authorized capability-bound onboarding.
func parseMCPRouteEnrollmentPath(escapedPath string) (string, string, bool) {
	rest, ok := strings.CutPrefix(escapedPath, routePathPrefix)
	if !ok {
		return "", "", false
	}
	seg, after, ok := strings.Cut(rest, "/")
	if !ok || !validRouteID(seg) {
		return "", "", false
	}
	capPart, ok := strings.CutPrefix(after, "mcp/e/")
	if !ok {
		return "", "", false
	}
	capPart = strings.TrimSuffix(capPart, "/")
	if !authz.ValidEnrollmentCap(capPart) {
		return "", "", false
	}
	return seg, capPart, true
}

// parseMCPRouteEnrollmentPRMPath matches
// /.well-known/oauth-protected-resource/r/<route-id>/mcp/e/<cap>.
func parseMCPRouteEnrollmentPRMPath(escapedPath string) (string, string, bool) {
	rest, ok := strings.CutPrefix(escapedPath, mcpWellKnownPrefix)
	if !ok {
		return "", "", false
	}
	seg, after, ok := strings.Cut(rest, "/")
	if !ok || !validRouteID(seg) {
		return "", "", false
	}
	capPart, ok := strings.CutPrefix(after, "mcp/e/")
	if !ok || !authz.ValidEnrollmentCap(capPart) {
		return "", "", false
	}
	return seg, capPart, true
}

// parseMCPRouteEnrollmentASMetadataPath matches both RFC 8414 path-inserted
// (/.well-known/oauth-authorization-server/r/<route-id>/oauth/e/<cap>) and
// appended (/r/<route-id>/oauth/e/<cap>/.well-known/...) discovery shapes.
func parseMCPRouteEnrollmentASMetadataPath(escapedPath string) (string, string, bool) {
	if rest, ok := strings.CutPrefix(escapedPath, mcpASWellKnownPrefix); ok {
		seg, after, ok := strings.Cut(rest, "/")
		if !ok || !validRouteID(seg) {
			return "", "", false
		}
		capPart, ok := strings.CutPrefix(after, "oauth/e/")
		if !ok || !authz.ValidEnrollmentCap(capPart) {
			return "", "", false
		}
		return seg, capPart, true
	}
	if rest, ok := strings.CutPrefix(escapedPath, routePathPrefix); ok {
		seg, after, ok := strings.Cut(rest, "/")
		if !ok || !validRouteID(seg) {
			return "", "", false
		}
		tail, ok := strings.CutPrefix(after, "oauth/e/")
		if !ok {
			return "", "", false
		}
		capPart, wk, ok := strings.Cut(tail, "/")
		if !ok || !authz.ValidEnrollmentCap(capPart) {
			return "", "", false
		}
		if wk != ".well-known/oauth-authorization-server" && wk != ".well-known/openid-configuration" {
			return "", "", false
		}
		return seg, capPart, true
	}
	return "", "", false
}

// parseMCPRouteEnrollmentOAuthPath matches connection-scoped OAuth protocol
// endpoints under /r/<route-id>/oauth/e/<cap>/{register,authorize,token,revoke,jwks}
// so discovery, issuance, refresh, revocation, and JWKS share one stable
// ConnectionIdentity (OCL-ENR-001).
func parseMCPRouteEnrollmentOAuthPath(escapedPath string) (string, string, string, bool) {
	rest, ok := strings.CutPrefix(escapedPath, routePathPrefix)
	if !ok {
		return "", "", "", false
	}
	seg, after, ok := strings.Cut(rest, "/")
	if !ok || !validRouteID(seg) {
		return "", "", "", false
	}
	tail, ok := strings.CutPrefix(after, "oauth/e/")
	if !ok {
		return "", "", "", false
	}
	capPart, ep, ok := strings.Cut(tail, "/")
	if !ok || !authz.ValidEnrollmentCap(capPart) {
		return "", "", "", false
	}
	switch ep {
	case "register":
		return seg, capPart, "/oauth/register", true
	case "authorize":
		return seg, capPart, "/oauth/authorize", true
	case "token":
		return seg, capPart, "/oauth/token", true
	case "revoke":
		return seg, capPart, "/oauth/revoke", true
	case "jwks":
		return seg, capPart, "/oauth/jwks", true
	default:
		return "", "", "", false
	}
}

// createMCPRoute binds a route ID to a live lease for the exact external
// host (test helper; production uses the publication create-or-rebind
// path in relay_mgmt_routes.go). It validates everything the resolver
// trusts: host canonicity, route-ID charset, known profile, ownership
// triple derived from the bound lease. Mode/profile compatibility is
// enforced at admission (P0-B), not here, so this stays a dumb mapping
// write.
func createMCPRoute(db *store.DB, externalHost, routeID, leaseID, profile string) error {
	if canonicalHost(externalHost) != externalHost || externalHost == "" {
		return errInvalidRoute("external host must be an exact canonical hostname")
	}
	if strings.Contains(externalHost, ":") {
		return errInvalidRoute("external host must not carry a port")
	}
	if !validRouteID(routeID) {
		return errInvalidRoute("invalid route id")
	}
	if leaseID == "" {
		return errInvalidRoute("lease id required")
	}
	if _, ok := parseIngressProfile(profile); !ok {
		return errInvalidRoute("unknown ingress profile")
	}
	var tenant, key, label string
	if err := db.SQL().QueryRow(`SELECT tenant_id, agent_key_id, label FROM leases WHERE id=?`,
		leaseID).Scan(&tenant, &key, &label); err != nil {
		return errInvalidRoute("unknown lease")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := db.SQL().Exec(
		`INSERT INTO mcp_publications(route_id, tenant_id, owner_key_id, external_host, profile, pub_name, target_path, lease_id, created_at, updated_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?)`,
		routeID, tenant, key, externalHost, profile, label, "/mcp", leaseID, now, now)
	return err
}

// deleteMCPRoute removes a publication mapping. Lease and session state
// are untouched: revocation and expiry already deny through admission.
func deleteMCPRoute(db *store.DB, routeID string) error {
	_, err := db.SQL().Exec(`DELETE FROM mcp_publications WHERE route_id=?`, routeID)
	return err
}

type routeError string

func (e routeError) Error() string { return "mcp route: " + string(e) }

func errInvalidRoute(reason string) error { return routeError(reason) }

// denyMCPRoute audits and counts one failed MCP path-route resolution
// (P1-D): unknown/revoked/mismatched publications and inadmissible
// bound leases each emit exactly one bounded admission rejection.
// No request detail enters the counter — cardinality stays fixed.
func (s *Server) denyMCPRoute(leaseID, reason string, code int) (*routeTarget, *Session, IngressProfile, int) {
	metrics.Global.MCPAdmissionRejects.Add(1)
	s.db.Audit("visitor", "", leaseID, "route", "denied", reason)
	return nil, nil, IngressInvalid, code
}

// admitRoutedLease is the single admission authority shared by wildcard
// host routing and path-route resolution: TTL expiry (with eviction and
// durable marking, matching route()), ACTIVE status, live session, and
// generation match. Neither ingress path duplicates these checks.
func (s *Server) admitRoutedLease(t *routeTarget, state string, expiresAt sql.NullString) (*routeTarget, *Session, int) {
	// MCP-bound denials count as bounded admission rejections (P1-D);
	// wildcard leases keep their existing counters. Generation
	// mismatches already count as FencingRejects and are not
	// double-counted here.
	mcpDeny := func(reason string, code int) (*routeTarget, *Session, int) {
		if IsMCPMode(t.AccessMode) {
			metrics.Global.MCPAdmissionRejects.Add(1)
			s.db.Audit("visitor", "", t.LeaseID, "route", "denied", reason)
		}
		return nil, nil, code
	}
	if expiresAt.Valid {
		for attempt := 0; attempt < 2; attempt++ {
			exp, err := time.Parse(time.RFC3339Nano, expiresAt.String)
			if err == nil && time.Now().UTC().Before(exp) {
				t.ExpiresAt = exp
				break
			}
			// Expiry is a terminal transition only if the exact row snapshot
			// is still current. Renewal may have committed after the route
			// lookup; in that case this CAS must not evict its live session.
			if s.leaseExpiryCASHook != nil {
				s.leaseExpiryCASHook(t.LeaseID)
			}
			res, updateErr := s.db.SQL().Exec(`UPDATE leases SET status=? WHERE id=? AND status=? AND generation=? AND expires_at=?`,
				lease.StateExpired, t.LeaseID, lease.StateActive, t.Generation, expiresAt.String)
			if updateErr == nil {
				if n, rowsErr := res.RowsAffected(); rowsErr == nil && n == 1 {
					s.evictLease(t.LeaseID)
					s.db.Audit("visitor", "", t.LeaseID, "route", "denied", "lease ttl expired")
					if IsMCPMode(t.AccessMode) {
						metrics.Global.MCPAdmissionRejects.Add(1)
					}
					return nil, nil, http.StatusNotFound
				}
			}
			var currentState string
			var currentGeneration uint64
			var currentExpiry sql.NullString
			if err := s.db.SQL().QueryRow(`SELECT status,generation,expires_at FROM leases WHERE id=?`, t.LeaseID).
				Scan(&currentState, &currentGeneration, &currentExpiry); err != nil {
				return nil, nil, http.StatusNotFound
			}
			if currentGeneration != t.Generation {
				metrics.Global.FencingRejects.Add(1)
				return nil, nil, http.StatusServiceUnavailable
			}
			if currentState != lease.StateActive {
				s.evictLease(t.LeaseID)
				return mcpDeny("route lease not active", http.StatusServiceUnavailable)
			}
			expiresAt = currentExpiry
			if attempt == 1 {
				// The row moved again during revalidation. Fail this request
				// closed without evicting a generation we did not observe.
				return nil, nil, http.StatusServiceUnavailable
			}
		}
	}
	if state != lease.StateActive {
		// Immediate termination (P0-A): a revocation/close racing an
		// established session must kill forwarding on the next
		// admission, not linger until the session idles out. The
		// periodic supervise revalidation bounds the remainder.
		s.evictLease(t.LeaseID)
		return mcpDeny("route lease not active", http.StatusServiceUnavailable)
	}
	sess, live := s.liveSession(t.LeaseID)
	if !live {
		return mcpDeny("route lease offline", http.StatusServiceUnavailable)
	}
	if sess.Generation != t.Generation {
		metrics.Global.FencingRejects.Add(1)
		return nil, nil, http.StatusServiceUnavailable
	}
	return t, sess, 0
}

// admitPathRoute admits one route-shaped request against the relay's
// configured external host and returns the admitted target plus a copy
// of the request with the mount prefix stripped exactly once, aimed at
// the given upstream backend path. It is the only path-route entry
// point: tool routes (/r/<id>/mcp -> /mcp) and discovery routes
// (/.well-known/.../r/<id>/mcp -> server-root well-known form) share
// this binding — host, row, profile/lease-mode match, TTL, ACTIVE
// status, live session, generation — and the same fail-closed mapping
// (unknown/expired -> 404, inactive -> 503). A non-route path returns
// code 0 with nil target, leaving wildcard handling to the caller.
// The caller must guarantee the request arrived on s.mcpHost.
func (s *Server) admitPathRoute(r *http.Request) (*routeTarget, *Session, *http.Request, int) {
	escaped := r.URL.EscapedPath()
	routeID, forwardPath, enrollCap := "", "", ""
	if id, ok := parseMCPRoutePath(escaped); ok {
		routeID, forwardPath = id, "/mcp"
	} else if id, cap, ok := parseMCPRouteEnrollmentPath(escaped); ok {
		routeID, forwardPath, enrollCap = id, "/mcp", cap
	} else if id, ok := parseMCPRouteMetadataPath(escaped); ok {
		routeID, forwardPath = id, mcpWellKnownUpstreamPath
	} else if id, cap, ok := parseMCPRouteEnrollmentPRMPath(escaped); ok {
		routeID, forwardPath, enrollCap = id, mcpWellKnownUpstreamPath, cap
	} else if id, fwd, ok := parseMCPRouteOAuthPath(escaped); ok {
		routeID, forwardPath = id, fwd
	} else if id, cap, fwd, ok := parseMCPRouteEnrollmentOAuthPath(escaped); ok {
		routeID, forwardPath, enrollCap = id, fwd, cap
	} else if id, fwd, ok := parseMCPRouteASMetadataPath(escaped); ok {
		routeID, forwardPath = id, fwd
	} else if id, fwd, ok := parseMCPRouteAppendedASMetadataPath(escaped); ok {
		routeID, forwardPath = id, fwd
	} else if id, cap, ok := parseMCPRouteEnrollmentASMetadataPath(escaped); ok {
		routeID, forwardPath, enrollCap = id, mcpASWellKnownUpstreamPath, cap
	} else {
		return nil, nil, nil, 0
	}
	t, sess, _, code := s.resolveMCPRouteID(routeID)
	if code != 0 {
		// A route-shaped path that cannot be admitted fails closed
		// with path-route semantics. It must never fall through to
		// wildcard routing, the control API, unlock pages, or a
		// default tenant.
		s.db.Audit("visitor", "", "", "route", "denied", "path route inadmissible")
		return nil, nil, nil, code
	}
	// Pending verification (P0-A): an unverified publication denies
	// the tool path at admission. The discovery metadata path is
	// unaffected so the publisher's verification probe can complete.
	// serveRouted re-enforces this for both ingress surfaces.
	if forwardPath == "/mcp" && !t.MCPVerified {
		s.db.Audit("visitor", "", t.LeaseID, "route", "denied", "publication unverified")
		metrics.Global.MCPAdmissionRejects.Add(1)
		return nil, nil, nil, http.StatusNotFound
	}
	r2 := r.Clone(r.Context())
	r2u := *r2.URL
	r2u.Path = forwardPath
	r2u.RawPath = ""
	r2.URL = &r2u
	if enrollCap != "" {
		r2 = withEnrollmentCap(r2, enrollCap)
	}
	return t, sess, r2, 0
}

// resolveMCPRouteID admits one parsed path route. The caller guarantees
// the request arrived on s.mcpHost; the row's bound host is re-verified
// here for defense in depth. Unknown IDs, host mismatches, unparseable
// profiles, missing leases, and failed lease admission all fail closed
// with wildcard-identical semantics (404 unknown/expired, 503 inactive).
func (s *Server) resolveMCPRouteID(routeID string) (*routeTarget, *Session, IngressProfile, int) {
	var rowHost, rowTenant, rowOwnerKey, profileStr, pubName string
	// NULL-safe: revoked tombstones detached by lease reclaim carry a
	// NULL active binding (P0-B); revocation is decided before the
	// binding is dereferenced. verified_at NULL means the publication
	// has not completed discovery verification and activation (P0-A).
	var leaseID sql.NullString
	var revoked, verified *string
	var desiredEnabled int
	var publicationGeneration int64
	err := s.db.SQL().QueryRow(
		`SELECT external_host, lease_id, profile, pub_name, revoked_at, verified_at, tenant_id, owner_key_id, desired_enabled, state_generation FROM mcp_publications WHERE route_id=?`,
		routeID).Scan(&rowHost, &leaseID, &profileStr, &pubName, &revoked, &verified, &rowTenant, &rowOwnerKey, &desiredEnabled, &publicationGeneration)
	if err != nil {
		return s.denyMCPRoute("", "unknown route id", http.StatusNotFound)
	}
	// A revoked publication stays permanently denied: reconnecting or
	// allocating a new lease must never revive it (P1-A).
	if revoked != nil {
		return s.denyMCPRoute(leaseID.String, "publication revoked", http.StatusNotFound)
	}
	// Administratively disabled routes return a non-revealing 404 with
	// no forwarding or active discovery, distinct from unexpected outages (503).
	if desiredEnabled == 0 {
		return s.denyMCPRoute(leaseID.String, "publication disabled", http.StatusNotFound)
	}
	// Past revocation, a live publication must have a bound lease: a
	// NULL binding here violates the reclaim invariant — fail closed
	// rather than resolving an unbound route (P0-B).
	if !leaseID.Valid || leaseID.String == "" {
		return s.denyMCPRoute("", "publication unbound", http.StatusNotFound)
	}
	bound := leaseID.String
	if rowHost != s.mcpHost {
		return s.denyMCPRoute(bound, "route host mismatch", http.StatusNotFound)
	}
	profile, ok := parseIngressProfile(profileStr)
	if !ok || profile == IngressInvalid {
		return s.denyMCPRoute(bound, "unknown route profile", http.StatusNotFound)
	}
	var t routeTarget
	var leaseTenant, leaseOwnerKey string
	var state string
	var expiresAt, reconnectUntil sql.NullString
	err = s.db.SQL().QueryRow(
		`SELECT id, tenant_id, agent_key_id, label, hostname, port, access_mode, generation, token_generation, status, expires_at, reconnect_until FROM leases WHERE id=?`,
		bound).Scan(&t.LeaseID, &leaseTenant, &leaseOwnerKey, &t.Label, &t.Hostname, &t.Port, &t.AccessMode, &t.Generation, &t.TokenGen, &state, &expiresAt, &reconnectUntil)
	if err != nil {
		return s.denyMCPRoute(bound, "route lease missing", http.StatusNotFound)
	}
	if leaseTenant != rowTenant || leaseOwnerKey != rowOwnerKey {
		return s.denyMCPRoute(bound, "route lease ownership mismatch", http.StatusNotFound)
	}
	if !mcpModeBinding(profile, t.AccessMode) {
		return s.denyMCPRoute(bound, "route profile/lease mode mismatch", http.StatusNotFound)
	}
	t.MCPProfile = profile
	t.ViaPathRoute = true
	t.MCPVerified = verified != nil
	t.RouteID = routeID
	t.PublicationGeneration = publicationGeneration
	t.TenantID = rowTenant
	t.PubName = pubName
	admitted, sess, code := s.admitRoutedLease(&t, state, expiresAt)
	if code != 0 {
		return nil, nil, IngressInvalid, code
	}
	return admitted, sess, profile, 0
}
