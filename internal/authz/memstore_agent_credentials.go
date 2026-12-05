package authz

import (
	"fmt"
	"strings"
	"time"
)

// MemStore agent credential state (OCL-AGENT-003 parity with SQLStore).
type memAgentCredential struct {
	AgentCredential
}

func (m *MemStore) ensureAgentCredentials() {
	if m.agentCredentials == nil {
		m.agentCredentials = map[string]*memAgentCredential{}
	}
}

// CreateAgentCredentialAuthorized mirrors the SQLStore transactional
// issuance: owner authority, federated policy, scope ceiling, and quota are
// validated before the credential, client, and grant are created under one
// lock, so no partial issuance is observable.
func (m *MemStore) CreateAgentCredentialAuthorized(auth PublicationMutationAuthority, iss AgentCredentialIssuance, now time.Time) (*AgentCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	c := iss.Credential
	if c.ID == "" || c.SecretHash == "" {
		return nil, fmt.Errorf("%w: agent credential id and secret_hash required", ErrInvalidInput)
	}
	if strings.TrimSpace(auth.OwnerKeyID) == "" {
		return nil, fmt.Errorf("%w: issuing owner key required for agent credential", ErrAuthorityRevoked)
	}
	if c.ExpiresAt.IsZero() || !c.ExpiresAt.After(now) {
		return nil, fmt.Errorf("%w: agent credential expiry must be in the future", ErrInvalidInput)
	}
	if c.ExpiresAt.Sub(now) > MaxAgentCredentialTTL {
		return nil, fmt.Errorf("%w: agent credential exceeds maximum lifetime", ErrInvalidInput)
	}
	client := iss.Client
	if client.ID == "" || client.Tenant == "" || client.Route == "" {
		return nil, fmt.Errorf("%w: agent client identity required", ErrInvalidInput)
	}
	if client.ClientMode != ClientModeAgent {
		return nil, fmt.Errorf("%w: agent credential requires client mode %q", ErrInvalidInput, ClientModeAgent)
	}
	if client.Tenant != auth.TenantID || client.Route != auth.RouteID {
		return nil, fmt.Errorf("%w: agent client identity must bind the publication's tenant and route", ErrInvalidInput)
	}
	label := strings.TrimSpace(c.Label)
	if len(label) > MaxAgentCredentialLabel {
		return nil, fmt.Errorf("%w: agent credential label too long", ErrInvalidInput)
	}
	// Owner authority over the publication (OCL-R29-006: strict predicate).
	if err := m.verifyAgentPublicationAuthorityLocked(auth); err != nil {
		return nil, err
	}
	// Issuance eligibility (OCL-R30-004): managed MCP ingress required for
	// NEW credentials.
	if err := m.verifyAgentIssuanceEligibilityLocked(auth); err != nil {
		return nil, err
	}
	if vp, ok := m.visitorPolicies[auth.TenantID+"\x00"+auth.RouteID]; ok && vp.IsActiveFederated() {
		return nil, fmt.Errorf("%w: agent credentials are prohibited on federated route", ErrFederatedPolicyRequired)
	}
	pubPol := DefaultPublicationAuthorityPolicy(auth.TenantID, auth.RouteID)
	if m.pubPolicies != nil {
		if p, exists := m.pubPolicies[auth.TenantID+"\x00"+auth.RouteID]; exists && p != nil {
			pubPol = *p
		}
	}
	scopes, err := NormalizeAgentCredentialScopes(nil)
	if err != nil {
		return nil, err
	}
	if ok, bad := ScopeSubset(scopes, pubPol.EffectiveAllowedScopes()); !ok {
		return nil, fmt.Errorf("%w: agent scope %q exceeds publication authority policy", ErrInvalidInput, bad)
	}
	m.ensureAgentCredentials()
	activeCount := 0
	for _, ac := range m.agentCredentials {
		if ac.TenantID == auth.TenantID && ac.RouteID == auth.RouteID &&
			ac.RevokedAt == nil && ac.ExpiresAt.After(now) {
			activeCount++
		}
	}
	if activeCount >= MaxAgentCredentialsPerRoute {
		return nil, ErrAgentCredentialQuota
	}
	// OCL-R30-006: parity with the SQLStore shared client inventory
	// (OCL-R29-011). Agent identities share the route's OAuth client quota;
	// counted under the same lock before any mutation.
	var clientCount int
	for _, cl := range m.clients {
		if cl.Tenant == auth.TenantID && cl.Route == auth.RouteID {
			clientCount++
		}
	}
	if clientCount >= MaxClientsPerRoute {
		return nil, fmt.Errorf("%w: route client inventory full (agent identities share the OAuth client quota)", ErrClientQuota)
	}
	// OCL-R28-008: EVERY fallible validation completes BEFORE any map
	// mutation — credential ID uniqueness, client ID uniqueness, digest
	// uniqueness included — so a rejected issuance leaves no partial state
	// (SQLStore rolls back its transaction; MemStore must never mutate).
	if _, exists := m.agentCredentials[c.ID]; exists {
		return nil, fmt.Errorf("%w: duplicate agent credential id %q", ErrStoreFault, c.ID)
	}
	for _, ac := range m.agentCredentials {
		if ac.SecretHash == c.SecretHash {
			return nil, fmt.Errorf("%w: duplicate agent credential digest", ErrStoreFault)
		}
	}
	if m.clients == nil {
		m.clients = map[string]*Client{}
	}
	if _, exists := m.clients[client.ID]; exists {
		return nil, fmt.Errorf("%w: duplicate agent client id %q", ErrStoreFault, client.ID)
	}
	nowUTC := now.UTC()
	cp := c
	cp.TenantID = auth.TenantID
	cp.RouteID = auth.RouteID
	cp.OwnerKeyID = auth.OwnerKeyID
	cp.Label = label
	cp.ClientID = client.ID
	cp.CreatedAt = nowUTC
	// All validation passed: insert credential, client, and grant under the
	// held lock with no fallible operations in between.
	m.agentCredentials[cp.ID] = &memAgentCredential{AgentCredential: cp}
	m.clients[client.ID] = &Client{
		ID: client.ID, Name: client.Name, RedirectURIs: nil,
		CreatedAt: nowUTC, RevokedAt: nil,
		Tenant: client.Tenant, Route: client.Route, ClientMode: ClientModeAgent,
	}
	if m.grants == nil {
		m.grants = map[string]*Grant{}
	}
	m.grants[grantKey(client.ID, client.Tenant, client.Route)] = &Grant{
		ClientID: client.ID, Tenant: client.Tenant, Route: client.Route,
		Status: GrantActive, CreatedAt: nowUTC, UpdatedAt: nowUTC,
		Provenance:    GrantProvenance{Method: GrantMethodAgentCredential},
		AllowedScopes: scopes,
	}
	return &cp, nil
}

// memPublicationAuthority is the minimal explicit publication authority
// fixture (OCL-R28-009): tenant, route, owner key, ingress profile, and
// revocation state. Test and relay-setup paths register one per publication
// so MemStore agent-credential mutations can enforce SQLStore-equivalent
// ownership semantics instead of deferring to the relay layer.
type memPublicationAuthority struct {
	tenantID   string
	routeID    string
	ownerKeyID string
	managedMCP bool
	revoked    bool
}

// SetPublicationAuthority registers (or replaces) the publication authority
// fixture for (tenant, route). Registered authorities are REQUIRED to match
// the mutating key; unregistered routes keep the pre-existing relay-layer
// contract for non-agent tests.
func (m *MemStore) SetPublicationAuthority(tenantID, routeID, ownerKeyID string, managedMCP, revoked bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.publicationAuthorities == nil {
		m.publicationAuthorities = map[string]*memPublicationAuthority{}
	}
	m.publicationAuthorities[tenantID+"\x00"+routeID] = &memPublicationAuthority{
		tenantID: tenantID, routeID: routeID, ownerKeyID: ownerKeyID,
		managedMCP: managedMCP, revoked: revoked,
	}
}

// publicationRevokedLocked reports whether the publication is absent or no
// longer owned by the issuing key (OCL-R28-009). With a registered
// authority fixture the ownership check is real: key must match, publication
// must be unrevoked and managed. Unregistered routes defer ownership
// validation to the relay layer (pre-existing contract).
func (m *MemStore) publicationRevokedLocked(tenant, route, ownerKeyID string) bool {
	if m.publicationAuthorities == nil {
		return false
	}
	pa, ok := m.publicationAuthorities[tenant+"\x00"+route]
	if !ok {
		return false
	}
	if ownerKeyID == "" || pa.ownerKeyID != ownerKeyID {
		return true
	}
	return pa.revoked
}

// verifyAgentPublicationAuthorityLocked is the STRICT agent-specific authority
// predicate (OCL-R29-006): every agent credential mutation — create, rotate,
// credential revoke, identity revoke — requires a nonempty owner key, a
// registered active unrevoked key, a registered publication owned by that
// key, and a nonrevoked publication. Ownership alone is SUFFICIENT for
// revocation (OCL-R30-004): an operator must not lose the ability to revoke
// a credential merely because a publication's ingress profile changed.
// Unlike verifyAgentKeyAuthorityLocked there are NO permissive exceptions:
// unregistered routes/keys deny agent mutations the same way the SQLStore
// ownership transaction does.
func (m *MemStore) verifyAgentPublicationAuthorityLocked(auth PublicationMutationAuthority) error {
	if auth.OwnerKeyID == "" {
		return fmt.Errorf("%w: issuing owner key required for agent credential", ErrAuthorityRevoked)
	}
	k, ok := m.agentKeys[auth.OwnerKeyID]
	if !ok {
		return fmt.Errorf("%w: unknown issuing owner key %q", ErrAuthorityRevoked, auth.OwnerKeyID)
	}
	if k.tenant != auth.TenantID || !k.active || k.revokedAt != nil {
		return fmt.Errorf("%w: key %q is not an active key of tenant %q", ErrAuthorityRevoked, auth.OwnerKeyID, auth.TenantID)
	}
	pa, ok := m.publicationAuthorities[auth.TenantID+"\x00"+auth.RouteID]
	if !ok {
		return fmt.Errorf("%w: route %q", ErrPublicationNotFound, auth.RouteID)
	}
	if pa.ownerKeyID != auth.OwnerKeyID {
		return fmt.Errorf("%w: publication %q is not owned by %q", ErrPublicationNotFound, auth.RouteID, auth.OwnerKeyID)
	}
	if pa.revoked {
		return fmt.Errorf("%w: publication %q is revoked", ErrPublicationNotFound, auth.RouteID)
	}
	return nil
}

// verifyAgentIssuanceEligibilityLocked verifies the publication is ELIGIBLE
// for NEW agent credentials (OCL-R30-004): managed MCP ingress profile,
// where the relay is the Authorization Server. Applied to create and rotate
// only, matching the SQLStore issuance-eligibility distinction.
func (m *MemStore) verifyAgentIssuanceEligibilityLocked(auth PublicationMutationAuthority) error {
	pa, ok := m.publicationAuthorities[auth.TenantID+"\x00"+auth.RouteID]
	if !ok || !pa.managedMCP {
		return fmt.Errorf("%w: publication %q does not use managed MCP ingress", ErrInvalidInput, auth.RouteID)
	}
	return nil
}

// getPublicationPolicyLocked exists for symmetry with the SQL path.
func (m *MemStore) getPublicationPolicyLocked(tenant, route string) (*PublicationAuthorityPolicy, error) {
	if m.pubPolicies != nil {
		if p, ok := m.pubPolicies[tenant+"\x00"+route]; ok && p != nil {
			return p, nil
		}
	}
	return nil, ErrPublicationNotFound
}

func (m *MemStore) GetAgentCredential(id, tenant, route string) (*AgentCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ac, ok := m.agentCredentials[id]
	if !ok || ac.TenantID != tenant || ac.RouteID != route {
		return nil, ErrAgentCredentialNotFound
	}
	cp := ac.AgentCredential
	return &cp, nil
}

func (m *MemStore) ListAgentCredentials(tenant, route string) ([]AgentCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []AgentCredential{}
	for _, ac := range m.agentCredentials {
		if ac.TenantID == tenant && ac.RouteID == route {
			out = append(out, ac.AgentCredential)
		}
	}
	// Newest first, matching SQLStore ORDER BY created_at DESC.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].CreatedAt.After(out[j-1].CreatedAt); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}

// RevokeAgentCredentialAuthorized revokes exactly ONE credential under one
// lock (OCL-R28-005 parity with SQLStore): the client identity and grant
// survive so a rotated successor keeps working; revoking a historical
// credential is an idempotent no-op on the identity. Full identity
// withdrawal uses RevokeAgentIdentityAuthorized.
func (m *MemStore) RevokeAgentCredentialAuthorized(auth PublicationMutationAuthority, credentialID string, now time.Time) (*AgentCredentialRotationResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	// Authority parity with SQLStore (OCL-R29-006: strict predicate).
	if err := m.verifyAgentPublicationAuthorityLocked(auth); err != nil {
		return nil, err
	}
	ac, ok := m.agentCredentials[credentialID]
	if !ok || ac.TenantID != auth.TenantID || ac.RouteID != auth.RouteID {
		return nil, ErrAgentCredentialNotFound
	}
	t := now.UTC()
	if ac.RevokedAt == nil {
		ac.RevokedAt = &t
	}
	// The client identity and grant are deliberately untouched
	// (OCL-R28-005): a rotated successor credential shares this identity
	// and must keep working.
	return &AgentCredentialRotationResult{
		PreviousID:       credentialID,
		PreviousClientID: ac.ClientID,
		TenantID:         auth.TenantID,
		RouteID:          auth.RouteID,
	}, nil
}

// RevokeAgentIdentityAuthorized withdraws the ENTIRE agent identity under
// one lock (OCL-R28-005): every credential of the client, the client itself,
// its grant, and its refresh tokens.
func (m *MemStore) RevokeAgentIdentityAuthorized(auth PublicationMutationAuthority, clientID string, now time.Time) (*ClientRevocationResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	// Authority parity with SQLStore (OCL-R29-006: strict predicate).
	if err := m.verifyAgentPublicationAuthorityLocked(auth); err != nil {
		return nil, err
	}
	cl, ok := m.clients[clientID]
	if !ok || cl.Tenant != auth.TenantID || cl.Route != auth.RouteID {
		return nil, fmt.Errorf("%w: unknown client %q", ErrNotFound, clientID)
	}
	t := now.UTC()
	revokedGrant := false
	if g, ok := m.grants[grantKey(clientID, auth.TenantID, auth.RouteID)]; ok && g.Status != GrantRevoked {
		g.Status = GrantRevoked
		g.SkipPairing = false
		g.UpdatedAt = t
		revokedGrant = true
	}
	revokedClient := cl.RevokedAt == nil
	if cl.RevokedAt == nil {
		cl.RevokedAt = &t
	}
	revokedRefresh := 0
	for _, r := range m.opaqueRefresh {
		if r.ClientID == clientID && r.Tenant == auth.TenantID && r.Route == auth.RouteID && r.RevokedAt == nil {
			r.RevokedAt = &t
			revokedRefresh++
		}
	}
	// Count only credentials newly revoked for this exact identity binding.
	revokedCredentials := 0
	for _, ac := range m.agentCredentials {
		if cl.ClientMode == ClientModeAgent && ac.ClientID == clientID && ac.TenantID == auth.TenantID && ac.RouteID == auth.RouteID && ac.RevokedAt == nil {
			stamp := t
			ac.RevokedAt = &stamp
			revokedCredentials++
		}
	}
	return &ClientRevocationResult{
		ClientID:                clientID,
		TenantID:                auth.TenantID,
		RouteID:                 auth.RouteID,
		RevokedOpaqueRefresh:    revokedRefresh,
		RevokedGrant:            revokedGrant,
		RevokedClient:           revokedClient,
		RevokedAgentCredentials: revokedCredentials,
	}, nil
}

// RotateAgentCredentialAuthorized revokes the previous credential and
// inserts the replacement under one lock; the previous credential survives
// any validation failure. The stable client identity, tenant, route, label,
// and issuing authority are preserved (OCL-R28-006 — no newClientID); the
// existing identity is validated BEFORE the previous credential is revoked.
func (m *MemStore) RotateAgentCredentialAuthorized(
	auth PublicationMutationAuthority,
	previousID string,
	replacement AgentCredential,
	now time.Time,
) (*AgentCredentialRotationResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if replacement.ID == "" || replacement.SecretHash == "" {
		return nil, fmt.Errorf("%w: replacement agent credential id and secret_hash required", ErrInvalidInput)
	}
	if replacement.ExpiresAt.IsZero() || !replacement.ExpiresAt.After(now) {
		return nil, fmt.Errorf("%w: replacement agent credential expiry must be in the future", ErrInvalidInput)
	}
	if replacement.ExpiresAt.Sub(now) > MaxAgentCredentialTTL {
		return nil, fmt.Errorf("%w: replacement agent credential exceeds maximum lifetime", ErrInvalidInput)
	}
	// Same federated-route prohibition as issuance (OCL-AGENT-003).
	if vp, ok := m.visitorPolicies[auth.TenantID+"\x00"+auth.RouteID]; ok && vp.IsActiveFederated() {
		return nil, fmt.Errorf("%w: agent credentials are prohibited on federated route", ErrFederatedPolicyRequired)
	}
	// Authority parity with SQLStore (OCL-R29-006: strict predicate).
	if err := m.verifyAgentPublicationAuthorityLocked(auth); err != nil {
		return nil, err
	}
	// Rotation mints a NEW credential: issuance eligibility applies
	// (OCL-R30-004).
	if err := m.verifyAgentIssuanceEligibilityLocked(auth); err != nil {
		return nil, err
	}
	label := strings.TrimSpace(replacement.Label)
	if len(label) > MaxAgentCredentialLabel {
		return nil, fmt.Errorf("%w: agent credential label too long", ErrInvalidInput)
	}
	prev, ok := m.agentCredentials[previousID]
	if !ok || prev.TenantID != auth.TenantID || prev.RouteID != auth.RouteID {
		return nil, ErrAgentCredentialNotFound
	}
	// Single-successor invariant: only the first rotation succeeds; a
	// concurrent second rotation fails instead of minting a second valid
	// successor (parity with the SQLStore conditional UPDATE).
	if prev.RevokedAt != nil {
		return nil, fmt.Errorf("%w: agent credential already rotated or revoked", ErrAgentCredentialNotFound)
	}
	// OCL-R28-006: validate the live identity BEFORE revoking the previous
	// credential. An expired credential may be replaced while its identity
	// remains authorized; a revoked identity or withdrawn scope may not.
	cl, ok := m.clients[prev.ClientID]
	if !ok || cl.RevokedAt != nil || cl.ClientMode != ClientModeAgent {
		return nil, fmt.Errorf("%w: agent client %q is revoked or not an agent identity", ErrAgentCredentialRevoked, prev.ClientID)
	}
	g, ok := m.grants[grantKey(prev.ClientID, auth.TenantID, auth.RouteID)]
	if !ok || g.Status != GrantActive {
		return nil, fmt.Errorf("%w: agent grant for client %q is not active", ErrAgentCredentialRevoked, prev.ClientID)
	}
	if g.Provenance.Method != GrantMethodAgentCredential {
		return nil, fmt.Errorf("%w: agent grant provenance is %q", ErrInvalidInput, g.Provenance.Method)
	}
	if ok, bad := ScopeSubset([]string{AgentAccessScope}, g.EffectiveAllowedScopes()); !ok {
		return nil, fmt.Errorf("%w: agent scope %q no longer within grant authority", ErrAgentCredentialRevoked, bad)
	}
	if m.pubPolicies != nil {
		if p, exists := m.pubPolicies[auth.TenantID+"\x00"+auth.RouteID]; exists && p != nil {
			grant := *g
			if err := ValidateScopeAuthority(AgentAccessScope, &grant, p); err != nil {
				return nil, fmt.Errorf("%w: agent scope authority withdrawn: %v", ErrAgentCredentialRevoked, err)
			}
		}
	}
	// OCL-R29-005: the active-credential quota uses the PROJECTED inventory.
	// An expired credential is not in the active count, so rotating it at
	// capacity would otherwise mint an additional active credential without
	// removing one. Evaluated under the lock.
	activeCount := 0
	for _, ac := range m.agentCredentials {
		if ac.TenantID == auth.TenantID && ac.RouteID == auth.RouteID &&
			ac.RevokedAt == nil && ac.ExpiresAt.After(now) {
			activeCount++
		}
	}
	projected := activeCount + 1
	if prev.Active(now) {
		projected--
	}
	if projected > MaxAgentCredentialsPerRoute {
		return nil, ErrAgentCredentialQuota
	}
	m.ensureAgentCredentials()
	if _, exists := m.agentCredentials[replacement.ID]; exists {
		return nil, fmt.Errorf("%w: duplicate replacement agent credential id %q", ErrStoreFault, replacement.ID)
	}
	t := now.UTC()
	prevRevokedAt := t
	prev.RevokedAt = &prevRevokedAt
	out := replacement
	out.ClientID = prev.ClientID
	out.TenantID = auth.TenantID
	out.RouteID = auth.RouteID
	out.OwnerKeyID = auth.OwnerKeyID
	if label == "" {
		out.Label = prev.Label // preserve the previous label (OCL-R28-006)
	} else {
		out.Label = label
	}
	out.CreatedAt = t
	m.agentCredentials[out.ID] = &memAgentCredential{AgentCredential: out}
	return &AgentCredentialRotationResult{
		PreviousID:       previousID,
		PreviousClientID: prev.ClientID,
		Replacement:      &out,
		TenantID:         auth.TenantID,
		RouteID:          auth.RouteID,
	}, nil
}

// ValidateAgentCredential mirrors the SQLStore admission predicate.
func (m *MemStore) ValidateAgentCredential(rawKey, tenant, route string, now time.Time) (*AgentCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !IsAgentKeyFormat(rawKey) {
		return nil, fmt.Errorf("%w: not an agent key", ErrInvalidInput)
	}
	presentedHash := AgentCredentialSecretHash(rawKey)
	// Select by the credential ID parsed from the key so the constant-time
	// digest comparison in VerifyAgentKeyDigest actually governs admission
	// (parity with the SQLStore lookup).
	credID := AgentKeyCredentialID(rawKey)
	var match *AgentCredential
	if ac, ok := m.agentCredentials[credID]; ok && ac.TenantID == tenant && ac.RouteID == route {
		cp := ac.AgentCredential
		match = &cp
	}
	if match == nil || !VerifyAgentKeyDigest(presentedHash, match.SecretHash) {
		return nil, ErrAgentCredentialNotFound
	}
	if match.Revoked() {
		return nil, ErrAgentCredentialRevoked
	}
	if match.Expired(now) {
		return nil, ErrAgentCredentialExpired
	}
	client, err := m.getClientLocked(match.ClientID)
	if err != nil || client == nil || client.RevokedAt != nil {
		return nil, fmt.Errorf("authz: agent client %q is revoked or unknown", match.ClientID)
	}
	if client.ClientMode != ClientModeAgent {
		return nil, fmt.Errorf("authz: client %q is not an agent identity", match.ClientID)
	}
	grant, err := m.getGrantLocked(match.ClientID, tenant, route)
	if err != nil {
		return nil, fmt.Errorf("authz: no grant for agent client %q: %w", match.ClientID, err)
	}
	if grant.Status != GrantActive {
		return nil, fmt.Errorf("authz: agent grant is %q", grant.Status)
	}
	if grant.Provenance.Method != GrantMethodAgentCredential {
		return nil, fmt.Errorf("authz: grant provenance %q is not an agent credential grant", grant.Provenance.Method)
	}
	// validateGrantPolicyLive calls store methods that take m.mu again, so
	// under the held lock only the local visitor-policy state is checked —
	// the same predicate the SQL path evaluates through validateGrantPolicyLive.
	if vp, ok := m.visitorPolicies[tenant+"\x00"+route]; ok && vp.IsActiveFederated() {
		return nil, fmt.Errorf("authz: agent client %q denied: federated visitor policy active", match.ClientID)
	}
	// Scope authority (OCL-R28-003 parity): AgentAccessScope against the
	// grant's EFFECTIVE ceiling and the current publication policy.
	if ok, bad := ScopeSubset([]string{AgentAccessScope}, grant.EffectiveAllowedScopes()); !ok {
		return nil, fmt.Errorf("authz: agent scope %q exceeds grant authority", bad)
	}
	if m.pubPolicies != nil {
		if p, exists := m.pubPolicies[tenant+"\x00"+route]; exists && p != nil {
			if err := ValidateScopeAuthority(AgentAccessScope, grant, p); err != nil {
				return nil, fmt.Errorf("authz: agent client %q scope authority denied: %w", match.ClientID, err)
			}
		}
	}
	return match, nil
}

// TouchAgentCredentialLastUsed records bounded last-use telemetry.
func (m *MemStore) TouchAgentCredentialLastUsed(id string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ac, ok := m.agentCredentials[id]
	if !ok || ac.RevokedAt != nil {
		return nil
	}
	t := now.UTC()
	ac.LastUsedAt = &t
	return nil
}

// getClientLocked reads a client with the lock held.
func (m *MemStore) getClientLocked(id string) (*Client, error) {
	c, ok := m.clients[id]
	if !ok {
		return nil, ErrAgentCredentialNotFound
	}
	cp := *c
	return &cp, nil
}

// getGrantLocked reads a grant with the lock held.
func (m *MemStore) getGrantLocked(clientID, tenant, route string) (*Grant, error) {
	g, ok := m.grants[grantKey(clientID, tenant, route)]
	if !ok {
		return nil, ErrAgentCredentialNotFound
	}
	cp := *g
	return &cp, nil
}
