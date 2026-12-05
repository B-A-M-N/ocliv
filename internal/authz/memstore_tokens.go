package authz

import (
	"fmt"
	"strings"
	"time"
)

// RevokeToken durably revokes a token by jti.
func (m *MemStore) RevokeToken(jti, clientID, tenant, route string) error {
	if jti == "" {
		return fmt.Errorf("authz: token jti is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.revocations == nil {
		m.revocations = map[string]time.Time{}
	}
	m.revocations[revocationKey(jti, tenant, route)] = time.Now()
	return nil
}

// BurnToken atomically revokes a token by jti and reports whether THIS
// call performed the burn. The check and the write share the mutex, so
// exactly one of several concurrent callers can burn a given token.
func (m *MemStore) BurnToken(jti, clientID, tenant, route string) (bool, error) {
	if jti == "" {
		return false, fmt.Errorf("authz: token jti is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.revocations == nil {
		m.revocations = map[string]time.Time{}
	}
	key := revocationKey(jti, tenant, route)
	if _, already := m.revocations[key]; already {
		return false, nil
	}
	m.revocations[key] = time.Now()
	return true, nil
}

// BurnRefreshTokenAuthorized atomically revalidates live client/grant/policy
// and scope authority AND burns the presented public refresh token jti under
// m.mu (OCL-R9-011, OCL-R14-001).
func (m *MemStore) BurnRefreshTokenAuthorized(jti, clientID, tenant, route, requestedScope string) (bool, error) {
	if jti == "" {
		return false, fmt.Errorf("%w: token jti is required", ErrInvalidGrant)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if aerr := m.validateLiveAuthorityLocked(clientID, tenant, route, requestedScope); aerr != nil {
		return false, aerr
	}
	if m.revocations == nil {
		m.revocations = map[string]time.Time{}
	}
	key := revocationKey(jti, tenant, route)
	if _, already := m.revocations[key]; already {
		return false, nil
	}
	m.revocations[key] = time.Now()
	return true, nil
}

// IsTokenRevoked reports whether a jti is revoked for this tenant+route.
func (m *MemStore) IsTokenRevoked(jti, tenant, route string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.revocations[revocationKey(jti, tenant, route)]
	return ok, nil
}
func revocationKey(jti, tenant, route string) string {
	return jti + "\x00" + tenant + "\x00" + route
}

// CreateCode stores a code. Codes are single-use and short-lived.
func (m *MemStore) CreateCode(c Code) error {
	if c.Code == "" {
		return fmt.Errorf("authz: code is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.codes[c.Code]; ok {
		return fmt.Errorf("authz: code collision")
	}
	cp := c
	m.codes[c.Code] = &cp
	return nil
}

// ConsumeCode atomically marks a code consumed and returns it, scoped to
// the expected client + tenant + route. The scope check happens before any
// consumption write, so a foreign route's redemption attempt can neither
// mint tokens nor destroy another route's pending code. A code can only be
// consumed once; an expired code is rejected.
func (m *MemStore) PeekCode(code, expectedClient, expectedTenant, expectedRoute string) (*Code, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.codes[code]
	if !ok {
		return nil, fmt.Errorf("authz: unknown authorization code")
	}
	if c.ClientID != expectedClient || c.Tenant != expectedTenant || c.Route != expectedRoute {
		return nil, fmt.Errorf("authz: authorization code is not bound to this client and route")
	}
	if c.ConsumedAt != nil {
		return nil, fmt.Errorf("authz: authorization code already used")
	}
	if c.Expired() {
		return nil, fmt.Errorf("authz: authorization code expired")
	}
	cp := *c
	return &cp, nil
}
func (m *MemStore) InvalidateCode(code, expectedClient, expectedTenant, expectedRoute string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.codes[code]
	if !ok {
		return nil
	}
	if c.ClientID != expectedClient || c.Tenant != expectedTenant || c.Route != expectedRoute {
		return nil
	}
	if c.ConsumedAt == nil {
		now := time.Now()
		c.ConsumedAt = &now
	}
	return nil
}
func (m *MemStore) ConsumeCode(code, expectedClient, expectedTenant, expectedRoute string) (*Code, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.codes[code]
	if !ok {
		return nil, fmt.Errorf("%w: unknown authorization code", ErrInvalidGrant)
	}
	if c.ClientID != expectedClient || c.Tenant != expectedTenant || c.Route != expectedRoute {
		return nil, fmt.Errorf("%w: authorization code is not bound to this client and route", ErrInvalidGrant)
	}
	if c.ConsumedAt != nil {
		return nil, fmt.Errorf("%w: authorization code already used", ErrInvalidGrant)
	}
	if c.Expired() {
		return nil, fmt.Errorf("%w: authorization code expired", ErrInvalidGrant)
	}
	now := time.Now()
	c.ConsumedAt = &now
	cp := *c
	return &cp, nil
}
func (m *MemStore) validateLiveAuthorityLocked(clientID, tenant, route, requestedScope string) error {
	cli, exists := m.clients[clientID]
	if !exists || cli.RevokedAt != nil {
		return fmt.Errorf("%w: client unknown or revoked", ErrInvalidGrant)
	}
	g := m.grants[grantKey(clientID, tenant, route)]
	vp := m.visitorPolicies[visitorPolicyKey(tenant, route)]
	if vp != nil && (!vp.Enabled || vp.RevokedAt != nil) {
		vp = nil
	}
	var tp *ClientTrustPolicy
	if g != nil && g.Provenance.TrustPolicyID != "" {
		if cand, ok := m.trustPolicies[g.Provenance.TrustPolicyID]; ok && cand.TenantID == tenant && cand.RouteID == route {
			tp = cand
		}
	}
	if err := evaluateGrantPolicySnapshot(g, vp, tp); err != nil {
		return err
	}
	var pubPol *PublicationAuthorityPolicy
	if m.pubPolicies != nil {
		if p, ok := m.pubPolicies[tenant+"\x00"+route]; ok && p != nil {
			if err := ValidatePublicationPolicy(*p); err != nil {
				return fmt.Errorf("%w: %v", ErrCorruptPublicationPolicy, err)
			}
			if p.Revision == 0 || p.UpdatedAt.IsZero() {
				return fmt.Errorf("%w: invalid revision or timestamp", ErrCorruptPublicationPolicy)
			}
			pubPol = p
		}
	}
	if pubPol == nil {
		def := DefaultPublicationAuthorityPolicy(tenant, route)
		pubPol = &def
	}
	return ValidateScopeAuthority(requestedScope, g, pubPol)
}
func (m *MemStore) ConsumeCodeWithOpaqueRefresh(code, expectedClient, expectedTenant, expectedRoute string, refresh *OpaqueRefresh) (*Code, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.codes[code]
	if !ok {
		return nil, fmt.Errorf("%w: unknown authorization code", ErrInvalidGrant)
	}
	if c.ClientID != expectedClient || c.Tenant != expectedTenant || c.Route != expectedRoute {
		return nil, fmt.Errorf("%w: authorization code is not bound to this client and route", ErrInvalidGrant)
	}
	if c.ConsumedAt != nil {
		return nil, fmt.Errorf("%w: authorization code already used", ErrInvalidGrant)
	}
	if c.Expired() {
		return nil, fmt.Errorf("%w: authorization code expired", ErrInvalidGrant)
	}
	if aerr := m.validateLiveAuthorityLocked(c.ClientID, c.Tenant, c.Route, c.Scope); aerr != nil {
		return nil, aerr
	}
	if refresh != nil {
		now := time.Now().UTC()
		if refresh.TokenHash == "" {
			return nil, fmt.Errorf("authz: opaque refresh token hash required")
		}
		if refresh.ClientID != c.ClientID || refresh.Tenant != c.Tenant || refresh.Route != c.Route {
			return nil, fmt.Errorf("authz: opaque refresh binding mismatch")
		}
		if strings.TrimSpace(refresh.Scope) == "" || strings.TrimSpace(refresh.Scope) != strings.TrimSpace(c.Scope) {
			return nil, fmt.Errorf("authz: opaque refresh scope mismatch")
		}
		if refresh.ExpiresAt.IsZero() || refresh.AbsoluteExpiresAt.IsZero() || !refresh.ExpiresAt.After(now) || refresh.ExpiresAt.After(refresh.AbsoluteExpiresAt) {
			return nil, fmt.Errorf("authz: opaque refresh expiry invalid")
		}
		if m.opaqueRefresh == nil {
			m.opaqueRefresh = map[string]*OpaqueRefresh{}
		}
		if _, dup := m.opaqueRefresh[refresh.TokenHash]; dup {
			return nil, fmt.Errorf("authz: duplicate opaque refresh token hash")
		}
		cpRef := *refresh
		m.opaqueRefresh[refresh.TokenHash] = &cpRef
	}
	now := time.Now()
	c.ConsumedAt = &now
	cp := *c
	return &cp, nil
}
func (m *MemStore) CreateOpaqueRefresh(r OpaqueRefresh) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.opaqueRefresh == nil {
		m.opaqueRefresh = map[string]*OpaqueRefresh{}
	}
	cp := r
	m.opaqueRefresh[r.TokenHash] = &cp
	return nil
}
func (m *MemStore) GetOpaqueRefresh(tokenHash, clientID, tenant, route string) (*OpaqueRefresh, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.opaqueRefresh == nil {
		return nil, fmt.Errorf("authz: opaque refresh not found")
	}
	r, ok := m.opaqueRefresh[tokenHash]
	if !ok {
		return nil, fmt.Errorf("authz: opaque refresh not found")
	}
	if r.ClientID != clientID || r.Tenant != tenant || r.Route != route {
		return nil, fmt.Errorf("authz: opaque refresh binding mismatch")
	}
	cp := *r
	return &cp, nil
}
func (m *MemStore) RotateOpaqueRefresh(oldHash, newHash, clientID, tenant, route, expectedScope string, now time.Time, extendBy time.Duration) (*OpaqueRefresh, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.opaqueRefresh == nil {
		return nil, fmt.Errorf("%w: opaque refresh not found", ErrInvalidGrant)
	}
	r, ok := m.opaqueRefresh[oldHash]
	if !ok {
		return nil, fmt.Errorf("%w: opaque refresh not found", ErrInvalidGrant)
	}
	if r.ClientID != clientID || r.Tenant != tenant || r.Route != route {
		return nil, fmt.Errorf("%w: opaque refresh binding mismatch", ErrInvalidGrant)
	}
	if r.RevokedAt != nil {
		// Replay detected (OCL-PAIR-009): revoke the affected refresh family
		// while preserving unrelated independent sessions. Legacy rows without
		// a family_id fall back to revoking the client+route lineage.
		for _, tok := range m.opaqueRefresh {
			if tok.ClientID == clientID && tok.Tenant == tenant && tok.Route == route && tok.RevokedAt == nil {
				if r.FamilyID == "" || tok.FamilyID == r.FamilyID {
					t := now
					tok.RevokedAt = &t
				}
			}
		}
		return nil, ErrRefreshReplay
	}
	if aerr := m.validateLiveAuthorityLocked(clientID, tenant, route, r.Scope); aerr != nil {
		return nil, aerr
	}
	if now.After(r.ExpiresAt) || now.After(r.AbsoluteExpiresAt) {
		return nil, fmt.Errorf("%w: opaque refresh expired", ErrInvalidGrant)
	}
	if strings.TrimSpace(r.Scope) == "" {
		return nil, fmt.Errorf("%w: opaque refresh missing scope", ErrInvalidGrant)
	}
	if strings.TrimSpace(expectedScope) == "" || strings.TrimSpace(r.Scope) != strings.TrimSpace(expectedScope) {
		return nil, fmt.Errorf("%w: opaque refresh scope mismatch", ErrInvalidGrant)
	}
	t := now
	r.RevokedAt = &t
	nextExp := now.Add(extendBy)
	if nextExp.After(r.AbsoluteExpiresAt) {
		nextExp = r.AbsoluteExpiresAt
	}
	next := &OpaqueRefresh{
		TokenHash:         newHash,
		FamilyID:          r.FamilyID,
		ClientID:          clientID,
		Tenant:            tenant,
		Route:             route,
		Scope:             r.Scope,
		ExpiresAt:         nextExp,
		AbsoluteExpiresAt: r.AbsoluteExpiresAt,
		LastUsedAt:        now,
	}
	m.opaqueRefresh[newHash] = next
	cp := *next
	return &cp, nil
}
func (m *MemStore) ExtendOpaqueRefresh(tokenHash, clientID, tenant, route, expectedScope string, now time.Time, extendBy time.Duration) (*OpaqueRefresh, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.opaqueRefresh == nil {
		return nil, fmt.Errorf("%w: opaque refresh not found", ErrInvalidGrant)
	}
	r, ok := m.opaqueRefresh[tokenHash]
	if !ok || r.RevokedAt != nil {
		return nil, fmt.Errorf("%w: opaque refresh revoked or not found", ErrInvalidGrant)
	}
	if r.ClientID != clientID || r.Tenant != tenant || r.Route != route {
		return nil, fmt.Errorf("%w: opaque refresh binding mismatch", ErrInvalidGrant)
	}
	if aerr := m.validateLiveAuthorityLocked(clientID, tenant, route, r.Scope); aerr != nil {
		return nil, aerr
	}
	if now.After(r.ExpiresAt) || now.After(r.AbsoluteExpiresAt) {
		return nil, fmt.Errorf("%w: opaque refresh expired", ErrInvalidGrant)
	}
	if strings.TrimSpace(r.Scope) == "" {
		return nil, fmt.Errorf("%w: opaque refresh missing scope", ErrInvalidGrant)
	}
	if strings.TrimSpace(expectedScope) == "" || strings.TrimSpace(r.Scope) != strings.TrimSpace(expectedScope) {
		return nil, fmt.Errorf("%w: opaque refresh scope mismatch", ErrInvalidGrant)
	}
	nextExp := now.Add(extendBy)
	if nextExp.After(r.AbsoluteExpiresAt) {
		nextExp = r.AbsoluteExpiresAt
	}
	r.ExpiresAt = nextExp
	r.LastUsedAt = now
	cp := *r
	return &cp, nil
}
func (m *MemStore) RevokeOpaqueRefresh(tokenHash, tenant, route string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.opaqueRefresh == nil {
		return nil
	}
	if r, ok := m.opaqueRefresh[tokenHash]; ok && r.Tenant == tenant && r.Route == route && r.RevokedAt == nil {
		t := now
		r.RevokedAt = &t
	}
	return nil
}
func (m *MemStore) RevokeOpaqueRefreshForClient(clientID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for _, r := range m.opaqueRefresh {
		if r.ClientID == clientID && r.RevokedAt == nil {
			t := now
			r.RevokedAt = &t
		}
	}
	return nil
}
