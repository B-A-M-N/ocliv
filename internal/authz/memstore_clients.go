package authz

import (
	"fmt"
	"sort"
	"time"
)

// RegisterClient adds a client. Re-registering an existing id is rejected.
func (m *MemStore) RegisterClient(c Client) error {
	if c.ID == "" {
		return fmt.Errorf("authz: client id is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[c.ID]; ok {
		return fmt.Errorf("authz: client %q already registered", c.ID)
	}
	cp := c
	// Parity with SQLStore defaultClientMode (OCL-R28-010): an empty mode is
	// public so ordinary public OAuth clients pass the exhaustive mode gate.
	if cp.ClientMode == "" {
		cp.ClientMode = "public"
	}
	m.clients[c.ID] = &cp
	return nil
}

// GetClient returns a copy of the client.
func (m *MemStore) GetClient(id string) (*Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[id]
	if !ok {
		return nil, fmt.Errorf("authz: unknown client %q", id)
	}
	cp := *c
	cp.RedirectURIs = append([]string(nil), c.RedirectURIs...)
	return &cp, nil
}

// RevokeClient marks a client revoked. It does not delete it: the id stays
// reserved so it cannot be re-registered to bypass the revocation.
func (m *MemStore) RevokeClient(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[id]
	if !ok {
		return fmt.Errorf("authz: unknown client %q", id)
	}
	now := time.Now()
	c.RevokedAt = &now
	return nil
}

// RevokeClientAuthority atomically revokes opaque refresh tokens, grant, and
// client identity under the store mutex (OCL-R15-005).
func (m *MemStore) RevokeClientAuthority(auth PublicationMutationAuthority, clientID string) (*ClientRevocationResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[clientID]
	if !ok || c.Tenant != auth.TenantID || c.Route != auth.RouteID {
		return nil, fmt.Errorf("%w: unknown client %q", ErrNotFound, clientID)
	}
	now := time.Now().UTC()
	res := &ClientRevocationResult{
		ClientID: clientID,
		TenantID: auth.TenantID,
		RouteID:  auth.RouteID,
	}
	for _, r := range m.opaqueRefresh {
		if r.ClientID == clientID && r.Tenant == auth.TenantID && r.Route == auth.RouteID && r.RevokedAt == nil {
			t := now
			r.RevokedAt = &t
			res.RevokedOpaqueRefresh++
		}
	}
	if g, ok := m.grants[grantKey(clientID, auth.TenantID, auth.RouteID)]; ok && g.Status != GrantRevoked {
		g.Status = GrantRevoked
		g.UpdatedAt = now
		res.RevokedGrant = true
	}
	if c.ClientMode == ClientModeAgent {
		for _, cred := range m.agentCredentials {
			if cred.ClientID == clientID && cred.TenantID == auth.TenantID && cred.RouteID == auth.RouteID && cred.RevokedAt == nil {
				t := now
				cred.RevokedAt = &t
				res.RevokedAgentCredentials++
			}
		}
	}
	if c.RevokedAt == nil {
		t := now
		c.RevokedAt = &t
		res.RevokedClient = true
	}
	return res, nil
}

// CountClients reports clients registered through one tenant + route.
func (m *MemStore) CountClients(tenant, route string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, c := range m.clients {
		if c.Tenant == tenant && c.Route == route {
			n++
		}
	}
	return n, nil
}

// TryRegisterClient is the in-memory bound check, safe LRU eviction, and
// insert under the store mutex, so the operation is atomic by construction.
// It deliberately does NOT call RegisterClient: sync.Mutex is not
// reentrant, so the insert is inlined here under the same lock hold.
func (m *MemStore) TryRegisterClient(c Client) error {
	if c.ID == "" {
		return fmt.Errorf("authz: client id is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tryRegisterClientLocked(c)
}
func (m *MemStore) tryRegisterClientLocked(c Client) error {
	if _, ok := m.clients[c.ID]; ok {
		return fmt.Errorf("authz: client %q already registered", c.ID)
	}
	n := 0
	claimed := make(map[string]bool, len(m.grants))
	for _, g := range m.grants {
		if g.Status == GrantActive || g.Status == GrantRevoked {
			claimed[grantKey(g.ClientID, g.Tenant, g.Route)] = true
		}
	}
	oldestID := ""
	var oldest time.Time
	for _, existing := range m.clients {
		if existing.Tenant == c.Tenant && existing.Route == c.Route {
			n++
			if existing.RevokedAt == nil && !claimed[grantKey(existing.ID, existing.Tenant, existing.Route)] &&
				(oldestID == "" || existing.CreatedAt.Before(oldest) ||
					existing.CreatedAt.Equal(oldest) && existing.ID < oldestID) {
				oldestID = existing.ID
				oldest = existing.CreatedAt
			}
		}
	}
	if n >= MaxClientsPerRoute {
		if oldestID == "" {
			return ErrClientQuota
		}
		if victim, ok := m.clients[oldestID]; ok {
			delete(m.grants, grantKey(oldestID, victim.Tenant, victim.Route))
		}
		delete(m.clients, oldestID)
	}
	cp := c
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now()
	}
	// Parity with SQLStore defaultClientMode (OCL-R28-010): an empty mode is
	// public. Leaving it empty would fail the exhaustive mode gate in
	// scopedClient and reject ordinary public OAuth clients.
	if cp.ClientMode == "" {
		cp.ClientMode = "public"
	}
	m.clients[c.ID] = &cp
	return nil
}

// PruneAbandonedClients removes registrations older than
// MaxPendingClientAge that no grant row attaches to. A revoked client
// and any client with a grant (active OR revoked) are preserved.
func (m *MemStore) PruneAbandonedClients(now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cutoff := now.Add(-MaxPendingClientAge)
	claimed := make(map[string]bool, len(m.grants))
	for _, g := range m.grants {
		if g.Status == GrantActive || g.Status == GrantRevoked {
			claimed[grantKey(g.ClientID, g.Tenant, g.Route)] = true
		}
	}
	n := 0
	for id, c := range m.clients {
		if c.RevokedAt != nil || claimed[grantKey(id, c.Tenant, c.Route)] {
			continue
		}
		if c.CreatedAt.Before(cutoff) {
			delete(m.grants, grantKey(id, c.Tenant, c.Route))
			delete(m.clients, id)
			n++
		}
	}
	return n, nil
}
func (m *MemStore) TryRegisterClientWithPendingGrant(c Client, tenant, route string) error {
	if c.ID == "" {
		return fmt.Errorf("authz: client id is required")
	}
	if tenant == "" || route == "" {
		return fmt.Errorf("authz: tenant and route are required for pending grant")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.tryRegisterClientLocked(c); err != nil {
		return err
	}
	now := time.Now()
	cp := Grant{
		ClientID:  c.ID,
		Tenant:    tenant,
		Route:     route,
		Status:    GrantPending,
		CreatedAt: now,
		UpdatedAt: now,
	}
	m.grants[grantKey(c.ID, tenant, route)] = &cp
	return nil
}

// TryRegisterClientWithTrustPolicy atomically verifies policyID under the
// store mutex, registers the client, and creates its ACTIVE direct grant.
func (m *MemStore) TryRegisterClientWithTrustPolicy(c Client, tenant, route, policyID string) error {
	if c.ID == "" {
		return fmt.Errorf("authz: client id is required")
	}
	if tenant == "" || route == "" || policyID == "" {
		return ErrTrustPolicyInactive
	}
	if c.Tenant != tenant || c.Route != route {
		return ErrTrustPolicyInactive
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	pol, ok := m.trustPolicies[policyID]
	if !ok || !pol.Enabled || pol.RevokedAt != nil || pol.TenantID != tenant || pol.RouteID != route {
		return ErrTrustPolicyInactive
	}
	if !ExactRedirectURISetEqual(pol.RedirectURIs, c.RedirectURIs) {
		return ErrTrustPolicyInactive
	}
	if err := m.tryRegisterClientLocked(c); err != nil {
		return err
	}
	now := c.CreatedAt
	if now.IsZero() {
		now = time.Now()
	}
	m.grants[grantKey(c.ID, tenant, route)] = &Grant{
		ClientID:    c.ID,
		Tenant:      tenant,
		Route:       route,
		Status:      GrantActive,
		SkipPairing: true,
		Provenance: GrantProvenance{
			Method:        GrantMethodTrustPolicy,
			TrustPolicyID: policyID,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	return nil
}

// CreateTrustPolicy stores a route-scoped exact-redirect trust policy.
func (m *MemStore) CreateTrustPolicy(p ClientTrustPolicy) error {
	if p.ID == "" || p.TenantID == "" || p.RouteID == "" {
		return fmt.Errorf("authz: trust policy requires id, tenant_id, and route_id")
	}
	uris, err := ValidateTrustRedirectURIs(p.RedirectURIs)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.trustPolicies == nil {
		m.trustPolicies = map[string]*ClientTrustPolicy{}
	}
	if _, exists := m.trustPolicies[p.ID]; exists {
		return fmt.Errorf("authz: trust policy %q already exists", p.ID)
	}
	cp := p
	cp.RedirectURIs = uris
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	m.trustPolicies[p.ID] = &cp
	return nil
}

// ListTrustPolicies returns active, unrevoked trust policies for a route.
func (m *MemStore) ListTrustPolicies(tenant, route string) ([]ClientTrustPolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ClientTrustPolicy, 0)
	for _, p := range m.trustPolicies {
		if p.TenantID == tenant && p.RouteID == route && p.Enabled && p.RevokedAt == nil {
			cp := *p
			cp.RedirectURIs = append([]string(nil), p.RedirectURIs...)
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// RevokeTrustPolicy revokes matching active trust policies by ID or kind, and
// atomically revokes all grants and opaque refresh tokens derived from those
// policies while leaving separately authorized grants intact (OCL-006).
func (m *MemStore) RevokeTrustPolicy(tenant, route, idOrKind string) (int, error) {
	if idOrKind == "" {
		return 0, fmt.Errorf("authz: policy id or kind is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	revokedIDs := map[string]bool{}
	n := 0
	for _, p := range m.trustPolicies {
		if p.TenantID == tenant && p.RouteID == route && p.RevokedAt == nil && (p.ID == idOrKind || p.Kind == idOrKind) {
			t := now
			p.Enabled = false
			p.RevokedAt = &t
			revokedIDs[p.ID] = true
			n++
		}
	}
	if len(revokedIDs) > 0 {
		for _, g := range m.grants {
			if g.Tenant == tenant && g.Route == route && g.Status != GrantRevoked && revokedIDs[g.Provenance.TrustPolicyID] {
				g.Status = GrantRevoked
				g.UpdatedAt = now
				for _, r := range m.opaqueRefresh {
					if r.ClientID == g.ClientID && r.Tenant == tenant && r.Route == route && r.RevokedAt == nil {
						t := now
						r.RevokedAt = &t
					}
				}
			}
		}
	}
	return n, nil
}
func visitorPolicyKey(tenant, route string) string {
	return tenant + "\x00" + route
}

// SetVisitorAuthPolicy configures or updates the route's visitor auth policy.
func (m *MemStore) SetVisitorAuthPolicy(p VisitorAuthPolicy) error {
	clean, err := ValidateVisitorAuthPolicy(p)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.visitorPolicies == nil {
		m.visitorPolicies = map[string]*VisitorAuthPolicy{}
	}
	key := visitorPolicyKey(clean.TenantID, clean.RouteID)
	now := time.Now().UTC()
	var rev int64 = 1
	if prev, ok := m.visitorPolicies[key]; ok && prev != nil {
		rev = prev.Revision + 1
		if clean.Mode == VisitorAuthModeFederated && clean.ClientSecret == "" &&
			prev.Issuer == clean.Issuer && prev.ClientID == clean.ClientID {
			clean.ClientSecret = prev.ClientSecret
		}
	}
	if clean.CreatedAt.IsZero() {
		clean.CreatedAt = now
	}
	clean.Revision = rev
	clean.UpdatedAt = now
	clean.RevokedAt = nil
	cp := clean
	m.visitorPolicies[key] = &cp
	return nil
}

// GetVisitorAuthPolicy returns the active, unrevoked visitor auth policy for (tenant, route).
func (m *MemStore) GetVisitorAuthPolicy(tenant, route string) (*VisitorAuthPolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.visitorPolicies[visitorPolicyKey(tenant, route)]
	if !ok || !p.Enabled || p.RevokedAt != nil {
		return nil, nil
	}
	cp := *p
	cp.AllowedSubjects = append([]string(nil), p.AllowedSubjects...)
	return &cp, nil
}

// RevokeVisitorAuthPolicy disables the route's visitor auth policy and
// atomically revokes dependent federated grants and opaque refresh tokens.
func (m *MemStore) RevokeVisitorAuthPolicy(tenant, route string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.visitorPolicies[visitorPolicyKey(tenant, route)]
	if !ok || p.RevokedAt != nil {
		return 0, nil
	}
	now := time.Now().UTC()
	t := now
	p.Enabled = false
	p.RevokedAt = &t
	p.UpdatedAt = now
	for _, g := range m.grants {
		if g.Tenant == tenant && g.Route == route && g.Status != GrantRevoked && g.Provenance.Method == GrantMethodFederatedOIDC {
			g.Status = GrantRevoked
			g.UpdatedAt = now
			for _, r := range m.opaqueRefresh {
				if r.ClientID == g.ClientID && r.Tenant == tenant && r.Route == route && r.RevokedAt == nil {
					rt := now
					r.RevokedAt = &rt
				}
			}
		}
	}
	return 1, nil
}
func (m *MemStore) CreateOIDCTransaction(tx OIDCTransaction) error {
	if tx.State == "" || tx.Nonce == "" {
		return fmt.Errorf("authz: oidc transaction requires state and nonce")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.oidcTx == nil {
		m.oidcTx = map[string]*OIDCTransaction{}
	}
	if _, dup := m.oidcTx[tx.State]; dup {
		return fmt.Errorf("authz: oidc transaction state collision")
	}
	cp := tx
	m.oidcTx[tx.State] = &cp
	return nil
}
func (m *MemStore) ConsumeOIDCTransaction(state, expectedTenant, expectedRoute string) (*OIDCTransaction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tx, ok := m.oidcTx[state]
	if !ok {
		return nil, fmt.Errorf("authz: unknown oidc transaction state")
	}
	if tx.Tenant != expectedTenant || tx.Route != expectedRoute {
		return nil, fmt.Errorf("authz: oidc transaction is not bound to this route")
	}
	if tx.ConsumedAt != nil {
		return nil, fmt.Errorf("authz: oidc transaction already consumed")
	}
	if tx.Expired() {
		return nil, fmt.Errorf("authz: oidc transaction expired")
	}
	now := time.Now().UTC()
	tx.ConsumedAt = &now
	cp := *tx
	return &cp, nil
}
func (m *MemStore) CountPendingOIDCTransactions(tenant, route string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, tx := range m.oidcTx {
		if tx.Tenant == tenant && tx.Route == route && tx.ConsumedAt == nil && !tx.Expired() {
			n++
		}
	}
	return n, nil
}

// MatchTrustPolicy returns the first active policy on (tenant, route) whose
// RedirectURIs set exactly equals redirectURIs.
func (m *MemStore) MatchTrustPolicy(tenant, route string, redirectURIs []string) (*ClientTrustPolicy, error) {
	policies, err := m.ListTrustPolicies(tenant, route)
	if err != nil {
		return nil, err
	}
	for i := range policies {
		if ExactRedirectURISetEqual(policies[i].RedirectURIs, redirectURIs) {
			cp := policies[i]
			cp.RedirectURIs = append([]string(nil), policies[i].RedirectURIs...)
			return &cp, nil
		}
	}
	return nil, nil
}

// RevokeTrustPolicyAuthorized revokes matching trust policies under the store mutex (OCL-R16-007).
func (m *MemStore) RevokeTrustPolicyAuthorized(auth PublicationMutationAuthority, idOrKind string) (int, error) {
	return m.RevokeTrustPolicy(auth.TenantID, auth.RouteID, idOrKind)
}

// SetVisitorAuthPolicyAuthorized persists a visitor auth policy under the store mutex (OCL-R16-007).
func (m *MemStore) SetVisitorAuthPolicyAuthorized(auth PublicationMutationAuthority, p VisitorAuthPolicy) error {
	if auth.TenantID != "" {
		p.TenantID = auth.TenantID
	}
	if auth.RouteID != "" {
		p.RouteID = auth.RouteID
	}
	if err := m.SetVisitorAuthPolicy(p); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return nil
}

// RevokeVisitorAuthPolicyAuthorized revokes a visitor auth policy under the store mutex (OCL-R16-007).
func (m *MemStore) RevokeVisitorAuthPolicyAuthorized(auth PublicationMutationAuthority) (int, error) {
	return m.RevokeVisitorAuthPolicy(auth.TenantID, auth.RouteID)
}
