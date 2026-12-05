package authz

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrCorruptPublicationPolicy reports a persisted publication authority policy
// row whose purpose, scope list, revision, or timestamp failed integrity checks
// (OCL-R14-004). Callers must fail closed rather than substituting defaults.
var ErrCorruptPublicationPolicy = errors.New("authz: corrupt publication policy")

// NoGrantScopesSentinel is persisted in authz_grants.allowed_scopes when a
// publication scope reduction permanently prunes all previously granted scopes
// from a client grant (OCL-R14-003). Unlike an empty/NULL legacy column (which
// defaults conservatively to DefaultGrantAllowedScopes), this sentinel permits
// zero scopes until an operator explicitly re-grants scopes.
const NoGrantScopesSentinel = "__none__"

// PublicationPurpose classifies the security purpose of a published route
// (OCL-R13-001). Ordinary MCP publications use PurposeMCP and can NEVER mint
// management write credentials.
type PublicationPurpose string

const (
	PurposeMCP        PublicationPurpose = "mcp"
	PurposeManagement PublicationPurpose = "management"
)

// PublicationAuthorityPolicy is the durable, immutable-route-bound scope policy
// for one (TenantID, RouteID) publication (OCL-R13-001).
type PublicationAuthorityPolicy struct {
	TenantID      string             `json:"tenant_id"`
	RouteID       string             `json:"route_id"`
	Purpose       PublicationPurpose `json:"purpose"`
	AllowedScopes []string           `json:"allowed_scopes"`
	Revision      uint64             `json:"revision"`
	UpdatedAt     time.Time          `json:"updated_at,omitempty"`
	// PrunedClients lists client IDs whose grant allowed_scopes were
	// permanently narrowed inside the same transaction when this policy
	// update removed scopes (OCL-R14-003).
	PrunedClients []string `json:"pruned_clients,omitempty"`
}

// GrantScopeMutationResult captures the committed state of a transaction-bound
// client grant-scope update (OCL-R14-002).
type GrantScopeMutationResult struct {
	TenantID       string    `json:"tenant_id"`
	RouteID        string    `json:"route_id"`
	ClientID       string    `json:"client_id"`
	AllowedScopes  []string  `json:"allowed_scopes"`
	PolicyRevision uint64    `json:"policy_revision"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// DefaultPublicationAuthorityPolicy returns the least-privileged default policy
// for ordinary MCP publications when no explicit durable policy row exists.
func DefaultPublicationAuthorityPolicy(tenant, routeID string) PublicationAuthorityPolicy {
	return PublicationAuthorityPolicy{
		TenantID:      tenant,
		RouteID:       routeID,
		Purpose:       PurposeMCP,
		AllowedScopes: []string{"mcp:tools", "offline_access"},
		Revision:      0,
	}
}

// DefaultGrantAllowedScopes returns the conservative default scope set for
// legacy and newly created grants (OCL-R13-002). Management write is NEVER
// granted by default.
func DefaultGrantAllowedScopes() []string {
	return []string{"mcp:tools", "offline_access"}
}

// ParseScopeString splits a space-delimited OAuth scope string into unique,
// order-preserving scope tokens.
func ParseScopeString(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, sc := range strings.Fields(strings.TrimSpace(raw)) {
		if !seen[sc] {
			seen[sc] = true
			out = append(out, sc)
		}
	}
	return out
}

// NormalizeScopeList deduplicates and trims a scope slice while preserving order.
func NormalizeScopeList(scopes []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, raw := range scopes {
		for _, sc := range strings.Fields(strings.TrimSpace(raw)) {
			if !seen[sc] {
				seen[sc] = true
				out = append(out, sc)
			}
		}
	}
	return out
}

// ValidatePublicationPolicy verifies that a PublicationAuthorityPolicy is
// well-formed and never allows management scopes on non-management publications.
func ValidatePublicationPolicy(p PublicationAuthorityPolicy) error {
	if strings.TrimSpace(p.TenantID) == "" || strings.TrimSpace(p.RouteID) == "" {
		return fmt.Errorf("authz: publication policy requires tenant_id and route_id")
	}
	if p.Purpose != PurposeMCP && p.Purpose != PurposeManagement {
		return fmt.Errorf("authz: unsupported publication purpose %q", p.Purpose)
	}
	scopes := NormalizeScopeList(p.AllowedScopes)
	if len(scopes) == 0 {
		return fmt.Errorf("authz: publication policy requires at least one allowed scope")
	}
	hasAccessScope := false
	for _, sc := range scopes {
		switch sc {
		case "mcp:tools":
			hasAccessScope = true
		case "offline_access":
		case "ocliv:read", "ocliv:write":
			if p.Purpose != PurposeManagement {
				return fmt.Errorf("authz: management scope %q is forbidden on %q publication", sc, p.Purpose)
			}
			hasAccessScope = true
		default:
			return fmt.Errorf("authz: unsupported scope %q in publication policy", sc)
		}
	}
	if !hasAccessScope {
		return fmt.Errorf("authz: publication policy must include at least one access scope")
	}
	return nil
}

// DecodeStoredPublicationPolicy strictly decodes and validates a persisted
// authz_publication_policies row (OCL-R14-004). Any empty scope set, unknown
// purpose, non-positive revision, or corrupt timestamp returns an error
// wrapping ErrCorruptPublicationPolicy rather than silently substituting
// conservative defaults.
func DecodeStoredPublicationPolicy(tenant, route, purpose, rawScopes string, revision int64, rawUpdatedAt string) (*PublicationAuthorityPolicy, error) {
	if revision <= 0 {
		return nil, fmt.Errorf("%w: invalid revision %d", ErrCorruptPublicationPolicy, revision)
	}
	ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(rawUpdatedAt))
	if err != nil || ts.IsZero() {
		return nil, fmt.Errorf("%w: invalid updated_at timestamp %q: %v", ErrCorruptPublicationPolicy, rawUpdatedAt, err)
	}
	scopes := ParseScopeString(rawScopes)
	if len(scopes) == 0 {
		return nil, fmt.Errorf("%w: empty persisted allowed_scopes", ErrCorruptPublicationPolicy)
	}
	pol := PublicationAuthorityPolicy{
		TenantID:      tenant,
		RouteID:       route,
		Purpose:       PublicationPurpose(strings.TrimSpace(purpose)),
		AllowedScopes: scopes,
		Revision:      uint64(revision),
		UpdatedAt:     ts,
	}
	if err := ValidatePublicationPolicy(pol); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptPublicationPolicy, err)
	}
	return &pol, nil
}

// IntersectScopes returns the subset of current scopes that are present in
// allowed, preserving order (OCL-R14-003).
func IntersectScopes(current, allowed []string) []string {
	allowSet := map[string]bool{}
	for _, sc := range NormalizeScopeList(allowed) {
		allowSet[sc] = true
	}
	var out []string
	for _, sc := range NormalizeScopeList(current) {
		if allowSet[sc] {
			out = append(out, sc)
		}
	}
	return out
}

// EffectiveAllowedScopes returns the publication policy's effective scopes,
// defaulting conservatively to ordinary MCP scopes only when nil or an
// unsaved default policy (Revision == 0) has an empty scope list.
func (p *PublicationAuthorityPolicy) EffectiveAllowedScopes() []string {
	if p == nil {
		return []string{"mcp:tools", "offline_access"}
	}
	if len(p.AllowedScopes) == 0 {
		if p.Revision == 0 {
			return []string{"mcp:tools", "offline_access"}
		}
		return nil
	}
	return NormalizeScopeList(p.AllowedScopes)
}

// AllowsManagementWrite reports whether this durable publication policy
// explicitly designates a management publication with ocliv:write enabled.
func (p *PublicationAuthorityPolicy) AllowsManagementWrite() bool {
	if p == nil || p.Purpose != PurposeManagement {
		return false
	}
	for _, sc := range p.AllowedScopes {
		if strings.TrimSpace(sc) == "ocliv:write" {
			return true
		}
	}
	return false
}

// EffectiveAllowedScopes returns the client grant's effective allowed scopes,
// defaulting conservatively to mcp:tools + offline_access for legacy rows with
// an empty scope list. Grants explicitly pruned to NoGrantScopesSentinel permit
// zero scopes (OCL-R14-003).
func (g *Grant) EffectiveAllowedScopes() []string {
	if g == nil || len(g.AllowedScopes) == 0 {
		return DefaultGrantAllowedScopes()
	}
	if len(g.AllowedScopes) == 1 && strings.TrimSpace(g.AllowedScopes[0]) == NoGrantScopesSentinel {
		return nil
	}
	return NormalizeScopeList(g.AllowedScopes)
}

// ScopeSubset reports whether every scope in requested is contained in allowed.
// If not, it returns false and the first disallowed scope.
func ScopeSubset(requested, allowed []string) (bool, string) {
	allowSet := map[string]bool{}
	for _, sc := range NormalizeScopeList(allowed) {
		allowSet[sc] = true
	}
	for _, sc := range NormalizeScopeList(requested) {
		if !allowSet[sc] {
			return false, sc
		}
	}
	return true, ""
}

// ValidateScopeAuthority enforces the canonical three-boundary contract
// (OCL-R13-002 / OCL-R13-003 / OCL-R14-001 / OCL-R14-004):
//
//	requested/token scopes ⊆ current client grant scopes ⊆ current publication scope policy
func ValidateScopeAuthority(scopeStr string, grant *Grant, pubPolicy *PublicationAuthorityPolicy) error {
	reqScopes := ParseScopeString(scopeStr)
	if len(reqScopes) == 0 {
		return fmt.Errorf("%w: empty scope", ErrInvalidGrant)
	}
	if pubPolicy != nil && pubPolicy.Revision > 0 {
		if err := ValidatePublicationPolicy(*pubPolicy); err != nil {
			return fmt.Errorf("%w: %v", ErrCorruptPublicationPolicy, err)
		}
	}
	pubAllowed := pubPolicy.EffectiveAllowedScopes()
	if len(pubAllowed) == 0 {
		return fmt.Errorf("%w: publication authority policy permits no scopes", ErrInvalidGrant)
	}
	if ok, bad := ScopeSubset(reqScopes, pubAllowed); !ok {
		return fmt.Errorf("%w: scope %q is not permitted by publication authority policy", ErrInvalidGrant, bad)
	}
	if grant != nil {
		grantAllowed := grant.EffectiveAllowedScopes()
		if ok, bad := ScopeSubset(reqScopes, grantAllowed); !ok {
			return fmt.Errorf("%w: scope %q exceeds client grant authority", ErrInvalidGrant, bad)
		}
	}
	return nil
}
