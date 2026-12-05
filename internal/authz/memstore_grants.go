package authz

import (
	"crypto/hmac"
	"crypto/subtle"
	"fmt"
	"sort"
	"strings"
	"time"
)

func grantKey(clientID, tenant, route string) string {
	return clientID + "\x00" + tenant + "\x00" + route
}

// CreateGrant stores a grant. Re-creating an existing grant is rejected so a
// pending approval cannot be silently overwritten.
func (m *MemStore) CreateGrant(g Grant) error {
	if g.ClientID == "" || g.Tenant == "" || g.Route == "" {
		return fmt.Errorf("authz: grant requires client, tenant, and route")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[g.ClientID]
	if !ok {
		return fmt.Errorf("authz: grant for unknown client %q", g.ClientID)
	}
	if c.Tenant == "" || c.Route == "" {
		return fmt.Errorf("authz: client %q has no route registration scope; refusing grant", g.ClientID)
	}
	if c.Tenant != g.Tenant || c.Route != g.Route {
		return fmt.Errorf("authz: client %q is registered for tenant %q route %q, not tenant %q route %q",
			g.ClientID, c.Tenant, c.Route, g.Tenant, g.Route)
	}
	k := grantKey(g.ClientID, g.Tenant, g.Route)
	if _, ok := m.grants[k]; ok {
		return fmt.Errorf("authz: grant already exists for client %q route %q", g.ClientID, g.Route)
	}
	cp := g
	if len(cp.AllowedScopes) == 0 {
		cp.AllowedScopes = DefaultGrantAllowedScopes()
	} else {
		cp.AllowedScopes = NormalizeScopeList(cp.AllowedScopes)
	}
	m.grants[k] = &cp
	return nil
}
func (m *MemStore) GetPublicationPolicy(tenant, route string) (*PublicationAuthorityPolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pubPolicies != nil {
		if p, ok := m.pubPolicies[tenant+"\x00"+route]; ok && p != nil {
			if err := ValidatePublicationPolicy(*p); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrCorruptPublicationPolicy, err)
			}
			if p.Revision == 0 || p.UpdatedAt.IsZero() {
				return nil, fmt.Errorf("%w: invalid revision or timestamp", ErrCorruptPublicationPolicy)
			}
			cp := *p
			cp.AllowedScopes = append([]string(nil), p.AllowedScopes...)
			return &cp, nil
		}
	}
	def := DefaultPublicationAuthorityPolicy(tenant, route)
	return &def, nil
}
func (m *MemStore) SetPublicationPolicy(p PublicationAuthorityPolicy) (*PublicationAuthorityPolicy, error) {
	return m.SetPublicationPolicyAuthorized(PublicationMutationAuthority{
		TenantID: p.TenantID,
		RouteID:  p.RouteID,
	}, p)
}
func (m *MemStore) SetPublicationPolicyAuthorized(auth PublicationMutationAuthority, p PublicationAuthorityPolicy) (*PublicationAuthorityPolicy, error) {
	if auth.TenantID != "" {
		p.TenantID = auth.TenantID
	}
	if auth.RouteID != "" {
		p.RouteID = auth.RouteID
	}
	if err := ValidatePublicationPolicy(p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pubPolicies == nil {
		m.pubPolicies = map[string]*PublicationAuthorityPolicy{}
	}
	key := p.TenantID + "\x00" + p.RouteID
	var curRev uint64
	if cur, ok := m.pubPolicies[key]; ok && cur != nil {
		curRev = cur.Revision
	}
	if auth.ExpectedRev != nil && curRev != *auth.ExpectedRev {
		return nil, fmt.Errorf("%w: expected revision %d, current is %d", ErrAuthorityConflict, *auth.ExpectedRev, curRev)
	}
	rev := curRev + 1
	norm := NormalizeScopeList(p.AllowedScopes)
	now := time.Now().UTC()
	var prunedClients []string
	for _, g := range m.grants {
		if g.Tenant == p.TenantID && g.Route == p.RouteID {
			cur := g.EffectiveAllowedScopes()
			if ok, _ := ScopeSubset(cur, norm); !ok {
				pruned := IntersectScopes(cur, norm)
				if len(pruned) > 0 {
					g.AllowedScopes = pruned
				} else {
					g.AllowedScopes = []string{NoGrantScopesSentinel}
				}
				g.UpdatedAt = now
				prunedClients = append(prunedClients, g.ClientID)
			}
		}
	}
	for _, e := range m.enrollments {
		if e.TenantID == p.TenantID && e.RouteID == p.RouteID && e.State == EnrollmentStateOpen && e.RevokedAt == nil {
			if ok, _ := ScopeSubset(e.AllowedScopes, norm); !ok {
				pruned := IntersectScopes(e.AllowedScopes, norm)
				if len(pruned) == 0 {
					e.State = EnrollmentStateRevoked
					e.RevokedAt = &now
				} else {
					e.AllowedScopes = pruned
				}
			}
		}
	}
	for _, c := range m.codes {
		if c.Tenant == p.TenantID && c.Route == p.RouteID && c.ConsumedAt == nil {
			if ok, _ := ScopeSubset(ParseScopeString(c.Scope), norm); !ok {
				c.ConsumedAt = &now
			}
		}
	}
	sort.Strings(prunedClients)
	saved := PublicationAuthorityPolicy{
		TenantID:      p.TenantID,
		RouteID:       p.RouteID,
		Purpose:       p.Purpose,
		AllowedScopes: norm,
		Revision:      rev,
		UpdatedAt:     now,
		PrunedClients: prunedClients,
	}
	m.pubPolicies[key] = &saved
	cp := saved
	cp.AllowedScopes = append([]string(nil), saved.AllowedScopes...)
	cp.PrunedClients = append([]string(nil), saved.PrunedClients...)
	return &cp, nil
}
func (m *MemStore) SetGrantAllowedScopes(clientID, tenant, route string, scopes []string) (*GrantScopeMutationResult, error) {
	return m.SetGrantAllowedScopesAuthorized(PublicationMutationAuthority{
		TenantID: tenant,
		RouteID:  route,
	}, clientID, scopes)
}
func (m *MemStore) SetGrantAllowedScopesAuthorized(auth PublicationMutationAuthority, clientID string, scopes []string) (*GrantScopeMutationResult, error) {
	norm := NormalizeScopeList(scopes)
	if len(norm) == 0 {
		return nil, fmt.Errorf("%w: grant allowed_scopes cannot be empty", ErrInvalidInput)
	}
	for _, sc := range norm {
		if sc == NoGrantScopesSentinel {
			return nil, fmt.Errorf("%w: reserved scope %q is not assignable", ErrInvalidInput, sc)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	pubPol := DefaultPublicationAuthorityPolicy(auth.TenantID, auth.RouteID)
	if m.pubPolicies != nil {
		if p, ok := m.pubPolicies[auth.TenantID+"\x00"+auth.RouteID]; ok && p != nil {
			if err := ValidatePublicationPolicy(*p); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrCorruptPublicationPolicy, err)
			}
			pubPol = *p
		}
	}
	if auth.ExpectedRev != nil && pubPol.Revision != *auth.ExpectedRev {
		return nil, fmt.Errorf("%w: expected policy revision %d, current is %d", ErrAuthorityConflict, *auth.ExpectedRev, pubPol.Revision)
	}
	if ok, bad := ScopeSubset(norm, pubPol.EffectiveAllowedScopes()); !ok {
		return nil, fmt.Errorf("%w: scope %q is not permitted by publication authority policy", ErrInvalidInput, bad)
	}
	g, ok := m.grants[grantKey(clientID, auth.TenantID, auth.RouteID)]
	if !ok {
		return nil, fmt.Errorf("%w: grant not found for client %q", ErrNotFound, clientID)
	}
	c, ok := m.clients[clientID]
	if !ok || c.Tenant != auth.TenantID || c.Route != auth.RouteID {
		return nil, fmt.Errorf("%w: client not found", ErrNotFound)
	}
	if c.ClientMode == ClientModeAgent {
		return nil, fmt.Errorf("%w: agent credential scopes are immutable", ErrInvalidInput)
	}
	now := time.Now().UTC()
	g.AllowedScopes = norm
	g.UpdatedAt = now
	return &GrantScopeMutationResult{
		TenantID:       auth.TenantID,
		RouteID:        auth.RouteID,
		ClientID:       clientID,
		AllowedScopes:  append([]string(nil), norm...),
		PolicyRevision: pubPol.Revision,
		UpdatedAt:      now,
	}, nil
}

// GetGrant returns a copy of the grant.
func (m *MemStore) GetGrant(clientID, tenant, route string) (*Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[grantKey(clientID, tenant, route)]
	if !ok {
		return nil, fmt.Errorf("authz: no grant for client %q route %q", clientID, route)
	}
	cp := *g
	return &cp, nil
}

// ApproveGrant flips a pending grant to active. If the client has not yet
// initiated an authorize request for this route, the grant is created active.
// A revoked grant is never resurrected: approval is not un-revocation.
func (m *MemStore) ApproveGrant(clientID, tenant, route string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := grantKey(clientID, tenant, route)
	g, ok := m.grants[k]
	if !ok {
		m.grants[k] = &Grant{
			ClientID:  clientID,
			Tenant:    tenant,
			Route:     route,
			Status:    GrantActive,
			CreatedAt: time.Now(),
			UpdatedAt: time.Now(),
		}
		return nil
	}
	if g.Status == GrantRevoked {
		return fmt.Errorf("authz: grant for client %q route %q is revoked; revocation is terminal", clientID, route)
	}
	g.Status = GrantActive
	g.UpdatedAt = time.Now()
	return nil
}

// ApproveGrantWithPairingSecret atomically activates the grant and issues
// the pairing credential. A failure at any step leaves the grant exactly as
// it was: no ACTIVE grant without a usable credential, and no credential
// for an unapproved grant.
func (m *MemStore) ApproveGrantWithPairingSecret(clientID, tenant, route, secret string, ttl time.Duration) error {
	if secret == "" {
		return fmt.Errorf("authz: pairing secret is required")
	}
	if ttl <= 0 {
		return fmt.Errorf("authz: pairing ttl must be positive")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c, cok := m.clients[clientID]
	if !cok {
		return fmt.Errorf("authz: approve grant for unknown client %q", clientID)
	}
	if c.Tenant == "" || c.Route == "" {
		return fmt.Errorf("authz: client %q has no route registration scope; refusing approval", clientID)
	}
	if c.Tenant != tenant || c.Route != route {
		return fmt.Errorf("authz: client %q is registered for tenant %q route %q, not tenant %q route %q",
			clientID, c.Tenant, c.Route, tenant, route)
	}
	if vp, ok := m.visitorPolicies[visitorPolicyKey(tenant, route)]; ok && vp.IsActiveFederated() {
		return fmt.Errorf("%w: pairing approval is prohibited on federated route", ErrFederatedPolicyRequired)
	}
	k := grantKey(clientID, tenant, route)
	now := time.Now()
	g, ok := m.grants[k]
	if !ok {
		g = &Grant{
			ClientID: clientID,
			Tenant:   tenant,
			Route:    route,
			Status:   GrantActive,
		}
		m.grants[k] = g
	}
	if g.Status == GrantRevoked {
		return fmt.Errorf("authz: grant for client %q route %q is revoked; revocation is terminal", clientID, route)
	}
	g.Status = GrantActive
	g.PairingHash = HashSecret(secret)
	g.PairingIssuedAt = now
	g.PairingExpiresAt = now.Add(ttl)
	g.PairingConsumedAt = nil
	g.Provenance = GrantProvenance{Method: GrantMethodPairing}
	g.UpdatedAt = now
	return nil
}

// ApproveGrantDirect activates a grant with SkipPairing=true for a client
// registered in the same tenant (allowing cross-route grants).
func (m *MemStore) ApproveGrantDirect(clientID, tenant, route string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, cok := m.clients[clientID]
	if !cok {
		return fmt.Errorf("authz: approve grant for unknown client %q", clientID)
	}
	if c.Tenant == "" {
		return fmt.Errorf("authz: client %q has no tenant registration scope; refusing approval", clientID)
	}
	if c.Tenant != tenant {
		return fmt.Errorf("authz: client %q is registered for tenant %q, not tenant %q",
			clientID, c.Tenant, tenant)
	}
	if vp, ok := m.visitorPolicies[visitorPolicyKey(tenant, route)]; ok && vp.IsActiveFederated() {
		return fmt.Errorf("%w: direct approval is prohibited on federated route", ErrFederatedPolicyRequired)
	}
	k := grantKey(clientID, tenant, route)
	now := time.Now()
	g, ok := m.grants[k]
	if !ok {
		g = &Grant{
			ClientID:  clientID,
			Tenant:    tenant,
			Route:     route,
			Status:    GrantActive,
			CreatedAt: now,
		}
		m.grants[k] = g
	}
	if g.Status == GrantRevoked {
		return fmt.Errorf("authz: grant for client %q route %q is revoked; revocation is terminal", clientID, route)
	}
	g.Status = GrantActive
	g.SkipPairing = true
	g.Provenance = GrantProvenance{Method: GrantMethodDirectOperator}
	g.UpdatedAt = now
	return nil
}

// ApproveGrantWithProvenance atomically activates a grant with explicit
// authorization provenance (OCL-005, OCL-006).
func (m *MemStore) ApproveGrantWithProvenance(clientID, tenant, route string, skipPairing bool, prov GrantProvenance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, cok := m.clients[clientID]
	if !cok {
		return fmt.Errorf("authz: approve grant for unknown client %q", clientID)
	}
	if c.Tenant == "" || c.Tenant != tenant {
		return fmt.Errorf("authz: client %q is not registered for tenant %q", clientID, tenant)
	}
	if prov.Method == "" {
		prov.Method = GrantMethodLegacy
	}
	k := grantKey(clientID, tenant, route)
	now := time.Now()
	g, ok := m.grants[k]
	if !ok {
		g = &Grant{
			ClientID:  clientID,
			Tenant:    tenant,
			Route:     route,
			Status:    GrantActive,
			CreatedAt: now,
		}
		m.grants[k] = g
	}
	if g.Status == GrantRevoked {
		return fmt.Errorf("authz: grant for client %q route %q is revoked; revocation is terminal", clientID, route)
	}
	g.Status = GrantActive
	g.SkipPairing = skipPairing
	g.Provenance = prov
	g.UpdatedAt = now
	return nil
}

// ApproveFederatedGrantAtomic transactionally validates client identity,
// redirect URI, current visitor policy state & revision, allowed issuer &
// subject, current trust policy, and grant revocation under the store lock
// before activating the federated grant (OCL-005).
func (m *MemStore) ApproveFederatedGrantAtomic(req FederatedGrantActivation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, cok := m.clients[req.ClientID]
	if !cok || c.RevokedAt != nil {
		return fmt.Errorf("authz: client %q unknown or revoked", req.ClientID)
	}
	if c.Tenant == "" || c.Tenant != req.Tenant || (c.Route != "" && c.Route != req.Route) {
		return fmt.Errorf("authz: client %q is not bound to tenant %q route %q", req.ClientID, req.Tenant, req.Route)
	}
	if req.RedirectURI != "" {
		if err := ValidateRedirectURI(req.RedirectURI, c.RedirectURIs); err != nil {
			return fmt.Errorf("authz: redirect_uri not bound to client: %w", err)
		}
	}
	vp, ok := m.visitorPolicies[visitorPolicyKey(req.Tenant, req.Route)]
	if !ok || !vp.IsActiveFederated() {
		return fmt.Errorf("%w: visitor auth policy inactive", ErrPolicyRevisionMismatch)
	}
	if req.ExpectedPolicyRevision > 0 && vp.Revision != req.ExpectedPolicyRevision {
		return fmt.Errorf("%w: expected revision %d, current %d", ErrPolicyRevisionMismatch, req.ExpectedPolicyRevision, vp.Revision)
	}
	if !vp.AllowsSubject(req.OwnerIssuer, req.OwnerSubject) {
		return fmt.Errorf("authz: subject %q under issuer %q is not allowed by active visitor policy", req.OwnerSubject, req.OwnerIssuer)
	}
	if vp.ClientPolicy != "" || req.TrustPolicyID != "" {
		if req.TrustPolicyID == "" {
			return fmt.Errorf("%w: missing required trust policy binding", ErrTrustPolicyInactive)
		}
		tp, tpok := m.trustPolicies[req.TrustPolicyID]
		if !tpok || !tp.Enabled || tp.RevokedAt != nil || tp.TenantID != req.Tenant || tp.RouteID != req.Route {
			return ErrTrustPolicyInactive
		}
		if !ExactRedirectURISetEqual(tp.RedirectURIs, c.RedirectURIs) {
			return ErrTrustPolicyInactive
		}
		if vp.ClientPolicy != "" && vp.ClientPolicy != "custom" && tp.Kind != vp.ClientPolicy {
			return ErrTrustPolicyInactive
		}
	}
	k := grantKey(req.ClientID, req.Tenant, req.Route)
	now := time.Now().UTC()
	g, exists := m.grants[k]
	if exists && g.Status == GrantRevoked {
		return fmt.Errorf("authz: grant for client %q route %q is revoked; revocation is terminal", req.ClientID, req.Route)
	}
	if !exists {
		g = &Grant{
			ClientID:  req.ClientID,
			Tenant:    req.Tenant,
			Route:     req.Route,
			CreatedAt: now,
		}
		m.grants[k] = g
	}
	g.Status = GrantActive
	g.SkipPairing = false
	g.Provenance = GrantProvenance{
		Method:        GrantMethodFederatedOIDC,
		TrustPolicyID: req.TrustPolicyID,
		OwnerIssuer:   req.OwnerIssuer,
		OwnerSubject:  req.OwnerSubject,
	}
	g.UpdatedAt = now
	return nil
}

// RevokeGrantsForRoute revokes every grant of one route.
func (m *MemStore) RevokeGrantsForRoute(tenant, route string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, g := range m.grants {
		if g.Tenant != tenant || g.Route != route || g.Status == GrantRevoked {
			continue
		}
		g.Status = GrantRevoked
		g.UpdatedAt = time.Now()
		n++
	}
	return n, nil
}

// RevokeGrant flips a grant to revoked. It is immediate and permanent.
func (m *MemStore) RevokeGrant(clientID, tenant, route string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[grantKey(clientID, tenant, route)]
	if !ok {
		return fmt.Errorf("authz: no grant to revoke for client %q route %q", clientID, route)
	}
	g.Status = GrantRevoked
	g.UpdatedAt = time.Now()
	return nil
}

// SetPairingSecret issues (or rotates) the pairing secret for a grant,
// storing only its hash, and stamps its expiry. Rotation clears any
// previous consumption state so a fresh credential starts clean.
func (m *MemStore) SetPairingSecret(clientID, tenant, route, secret string, ttl time.Duration) error {
	if secret == "" {
		return fmt.Errorf("authz: pairing secret is required")
	}
	if ttl <= 0 {
		return fmt.Errorf("authz: pairing ttl must be positive")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[grantKey(clientID, tenant, route)]
	if !ok {
		return fmt.Errorf("authz: no grant for client %q route %q", clientID, route)
	}
	now := time.Now()
	g.PairingHash = HashSecret(secret)
	g.PairingIssuedAt = now
	g.PairingExpiresAt = now.Add(ttl)
	g.PairingConsumedAt = nil
	g.UpdatedAt = now
	return nil
}

// ConsumePairingSecret validates and burns the secret in one step. A
// missing, expired, consumed, or mismatched secret fails closed; only the
// single correct use marks the credential consumed.
func (m *MemStore) ConsumePairingSecret(clientID, tenant, route, secret string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[grantKey(clientID, tenant, route)]
	if !ok {
		return false, fmt.Errorf("authz: no grant for client %q route %q", clientID, route)
	}
	if g.PairingHash == "" {
		return false, nil
	}
	if g.PairingConsumedAt != nil {
		return false, nil
	}
	if !g.PairingExpiresAt.IsZero() && time.Now().After(g.PairingExpiresAt) {
		return false, nil
	}
	if !hmac.Equal([]byte(g.PairingHash), []byte(HashSecret(secret))) {
		return false, nil
	}
	now := time.Now()
	g.PairingConsumedAt = &now
	return true, nil
}

// CountPendingConsents reports unconsumed, unexpired challenges for a route.
func (m *MemStore) CountPendingConsents(tenant, route string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, c := range m.consent {
		if c.Tenant == tenant && c.Route == route && c.ConsumedAt == nil && !c.Expired() {
			n++
		}
	}
	return n, nil
}

// ListPendingConsents returns unconsumed, unexpired, pending consent
// transactions for (tenant, route), newest first.
func (m *MemStore) ListPendingConsents(tenant, route string) ([]Consent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Consent, 0)
	for _, c := range m.consent {
		dec := c.Decision
		if dec == "" {
			dec = "pending"
		}
		if c.Tenant == tenant && c.Route == route && c.ConsumedAt == nil && !c.Expired() && dec == "pending" {
			cp := *c
			cp.Decision = dec
			if cl, ok := m.clients[c.ClientID]; ok && cl != nil {
				cp.ClientName = cl.Name
			}
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ExpiresAt.After(out[j].ExpiresAt)
	})
	return out, nil
}

// GetConsentStatus returns the current state of a consent challenge scoped to
// (tenant, route) without consuming it.
func (m *MemStore) GetConsentStatus(challenge, tenant, route string) (*Consent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.consent[challenge]
	if !ok || c.Tenant != tenant || c.Route != route {
		return nil, fmt.Errorf("authz: unknown consent challenge")
	}
	cp := *c
	if cp.Decision == "" {
		cp.Decision = "pending"
	}
	return &cp, nil
}

// DecideConsentTransaction atomically approves or denies one pending consent
// transaction on behalf of the authenticated publisher operator (Ed25519 keyID).
func (m *MemStore) DecideConsentTransaction(challenge, tenant, route, operatorKeyID string, approve bool) (*Consent, error) {
	return m.decideConsentTransaction(nil, challenge, tenant, route, operatorKeyID, approve)
}

// DecideConsentTransactionAuthorized verifies live publication ownership in
// the same critical section as the consent decision (OCL-PAIR-007).
func (m *MemStore) DecideConsentTransactionAuthorized(auth PublicationMutationAuthority, challenge, operatorKeyID string, approve bool) (*Consent, error) {
	if auth.TenantID == "" || auth.RouteID == "" || auth.OwnerKeyID == "" {
		return nil, fmt.Errorf("%w: tenant, route, and owner key required", ErrPublicationNotFound)
	}
	if operatorKeyID == "" {
		operatorKeyID = auth.OwnerKeyID
	}
	return m.decideConsentTransaction(&auth, challenge, auth.TenantID, auth.RouteID, operatorKeyID, approve)
}

func (m *MemStore) decideConsentTransaction(auth *PublicationMutationAuthority, challenge, tenant, route, operatorKeyID string, approve bool) (*Consent, error) {
	if challenge == "" || tenant == "" || route == "" {
		return nil, fmt.Errorf("authz: challenge, tenant, and route are required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if vp, ok := m.visitorPolicies[visitorPolicyKey(tenant, route)]; ok && vp.IsActiveFederated() {
		return nil, fmt.Errorf("%w: native consent decision prohibited on federated route", ErrFederatedPolicyRequired)
	}
	c, ok := m.consent[challenge]
	if !ok || c.Tenant != tenant || c.Route != route {
		return nil, fmt.Errorf("authz: unknown consent challenge")
	}
	if c.ConsumedAt != nil {
		return nil, fmt.Errorf("authz: consent challenge already consumed")
	}
	if c.Expired() {
		return nil, fmt.Errorf("authz: consent challenge expired")
	}
	if c.Decision != "" && c.Decision != "pending" {
		return nil, fmt.Errorf("authz: consent challenge already %s", c.Decision)
	}
	cl, cok := m.clients[c.ClientID]
	if !cok || cl.RevokedAt != nil || cl.Tenant != tenant || (cl.Route != "" && cl.Route != route) {
		return nil, fmt.Errorf("authz: client %q is unknown or revoked", c.ClientID)
	}
	now := time.Now().UTC()
	if approve {
		pubPol := DefaultPublicationAuthorityPolicy(tenant, route)
		if m.pubPolicies != nil {
			if p, ok := m.pubPolicies[tenant+"\x00"+route]; ok && p != nil {
				pubPol = *p
			}
		}
		pubAllowed := pubPol.EffectiveAllowedScopes()
		approvedScopes := ParseScopeString(c.Scope)
		if len(approvedScopes) == 0 {
			return nil, fmt.Errorf("%w: consent transaction has no requested scopes", ErrInvalidInput)
		}
		if ok, bad := ScopeSubset(approvedScopes, pubAllowed); !ok {
			return nil, fmt.Errorf("authz: consent scope %q is no longer permitted by publication authority policy", bad)
		}
		k := grantKey(c.ClientID, tenant, route)
		g, gok := m.grants[k]
		if gok && g.Status == GrantRevoked {
			return nil, fmt.Errorf("authz: grant for client %q route %q is revoked; revocation is terminal", c.ClientID, route)
		}
		wasActive := gok && g.Status == GrantActive
		if !gok {
			g = &Grant{ClientID: c.ClientID, Tenant: tenant, Route: route, CreatedAt: now}
			m.grants[k] = g
		}
		// OCL-PAIR-008: First activation grants ONLY the exact transaction-approved scopes.
		var finalScopes []string
		if wasActive {
			merged := NormalizeScopeList(append(g.AllowedScopes, approvedScopes...))
			for _, sc := range merged {
				if ok, _ := ScopeSubset([]string{sc}, pubAllowed); ok {
					finalScopes = append(finalScopes, sc)
				}
			}
		} else {
			finalScopes = approvedScopes
		}
		if len(finalScopes) == 0 {
			finalScopes = approvedScopes
		}
		g.Status = GrantActive
		g.SkipPairing = false
		g.Provenance = GrantProvenance{Method: GrantMethodOperatorTx}
		g.AllowedScopes = finalScopes
		g.UpdatedAt = now
		c.Decision = "approved"
	} else {
		c.Decision = "denied"
	}
	t := now
	c.DecidedAt = &t
	c.DecidedByKeyID = operatorKeyID
	cp := *c
	cp.ClientName = cl.Name
	return &cp, nil
}

// ConsumeDecidedConsent atomically consumes an approved or denied consent
// transaction scoped to (tenant, route) so it can complete at most once.
func (m *MemStore) ConsumeDecidedConsent(challenge, expectedTenant, expectedRoute string) (*Consent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.consent[challenge]
	if !ok || c.Tenant != expectedTenant || c.Route != expectedRoute {
		return nil, fmt.Errorf("authz: unknown consent challenge")
	}
	if c.ConsumedAt != nil {
		return nil, fmt.Errorf("authz: consent challenge already consumed")
	}
	if c.Expired() {
		return nil, fmt.Errorf("authz: consent challenge expired")
	}
	if c.Decision != "approved" && c.Decision != "denied" {
		return nil, fmt.Errorf("authz: consent challenge is still pending operator decision")
	}
	now := time.Now().UTC()
	c.ConsumedAt = &now
	cp := *c
	return &cp, nil
}

// CompleteApprovedConsentWithCode atomically validates browser proof, visitor
// policy, live client/grant/scope authority, consumes the decided consent, and
// persists preparedCode under m.mu (OCL-PAIR-005, OCL-PAIR-006).
func (m *MemStore) CompleteApprovedConsentWithCode(challenge, expectedTenant, expectedRoute, browserProofHash string, preparedCode Code) (*Consent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if vp, ok := m.visitorPolicies[visitorPolicyKey(expectedTenant, expectedRoute)]; ok && vp.IsActiveFederated() {
		return nil, fmt.Errorf("%w: route requires federated visitor authentication", ErrFederatedPolicyRequired)
	}
	c, ok := m.consent[challenge]
	if !ok || c.Tenant != expectedTenant || c.Route != expectedRoute {
		return nil, fmt.Errorf("authz: unknown consent challenge")
	}
	if c.ConsumedAt != nil {
		return nil, fmt.Errorf("authz: consent challenge already consumed")
	}
	if c.Expired() {
		return nil, fmt.Errorf("authz: consent challenge expired")
	}
	if c.Decision != "approved" && c.Decision != "denied" {
		return nil, fmt.Errorf("authz: consent challenge is still pending operator decision")
	}
	if c.BrowserProofHash != "" {
		if len(browserProofHash) == 0 || subtle.ConstantTimeCompare([]byte(browserProofHash), []byte(c.BrowserProofHash)) != 1 {
			return nil, ErrBrowserProofMismatch
		}
	}
	if c.Decision == "approved" {
		scope := strings.TrimSpace(c.Scope)
		if scope == "" {
			scope = "mcp:tools offline_access"
		}
		if aerr := m.validateLiveAuthorityLocked(c.ClientID, expectedTenant, expectedRoute, scope); aerr != nil {
			return nil, aerr
		}
		if preparedCode.Code == "" {
			return nil, fmt.Errorf("%w: prepared authorization code is required", ErrInvalidInput)
		}
		if _, dup := m.codes[preparedCode.Code]; dup {
			return nil, fmt.Errorf("authz: code collision")
		}
		preparedCode.ClientID = c.ClientID
		preparedCode.Tenant = expectedTenant
		preparedCode.Route = expectedRoute
		preparedCode.RedirectURI = c.RedirectURI
		preparedCode.Challenge = c.CodeChallenge
		if preparedCode.ChallengeMethod == "" {
			preparedCode.ChallengeMethod = "S256"
		}
		preparedCode.Scope = scope
		cpCode := preparedCode
		m.codes[cpCode.Code] = &cpCode
	}
	now := time.Now().UTC()
	c.ConsumedAt = &now
	cp := *c
	return &cp, nil
}

// PruneAuthzExpired drops consumed/expired codes, consumed/expired
// challenges, and revocations past DefaultRevocationRetention.
func (m *MemStore) PruneAuthzExpired(now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for code, c := range m.codes {
		if c.ConsumedAt != nil || now.After(c.ExpiresAt) {
			delete(m.codes, code)
		}
	}
	for ch, c := range m.consent {
		if c.ConsumedAt != nil || now.After(c.ExpiresAt) {
			delete(m.consent, ch)
		}
	}
	for st, tx := range m.oidcTx {
		if tx.ConsumedAt != nil || now.After(tx.ExpiresAt) {
			delete(m.oidcTx, st)
		}
	}
	cutoff := now.Add(-DefaultRevocationRetention)
	for key, at := range m.revocations {
		if at.Before(cutoff) {
			delete(m.revocations, key)
		}
	}
	return nil
}

// CreateConsent stores a one-time consent challenge.
func (m *MemStore) CreateConsent(c Consent) error {
	if c.Challenge == "" {
		return fmt.Errorf("authz: consent challenge is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.consent == nil {
		m.consent = map[string]*Consent{}
	}
	if _, ok := m.consent[c.Challenge]; ok {
		return fmt.Errorf("authz: consent challenge collision")
	}
	cp := c
	m.consent[c.Challenge] = &cp
	return nil
}

// ConsumeConsent atomically marks a challenge consumed and returns it.
func (m *MemStore) ConsumeConsent(challenge string) (*Consent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.consent[challenge]
	if !ok {
		return nil, fmt.Errorf("authz: unknown consent challenge")
	}
	if c.ConsumedAt != nil {
		return nil, fmt.Errorf("authz: consent challenge already used")
	}
	if c.Expired() {
		return nil, fmt.Errorf("authz: consent challenge expired")
	}
	now := time.Now()
	c.ConsumedAt = &now
	cp := *c
	return &cp, nil
}
