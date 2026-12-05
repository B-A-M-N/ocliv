package authz

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

func (m *MemStore) CreateEnrollmentAuthorized(auth PublicationMutationAuthority, e Enrollment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e.ID == "" || e.CapHash == "" {
		return fmt.Errorf("%w: enrollment id and cap_hash required", ErrInvalidInput)
	}
	if err := m.verifyAgentPublicationAuthorityLocked(auth); err != nil {
		return err
	}
	if e.ExpiresAt.IsZero() || !e.ExpiresAt.After(e.CreatedAt) {
		return fmt.Errorf("%w: enrollment expiry must be after creation", ErrInvalidInput)
	}
	if err := validateEnrollmentLifetime(e.CreatedAt, e.ExpiresAt); err != nil {
		return err
	}
	canonicalScopes := NormalizeScopeList(e.AllowedScopes)
	if len(canonicalScopes) == 0 {
		return fmt.Errorf("%w: invalid enrollment scopes", ErrInvalidInput)
	}
	if vp, ok := m.visitorPolicies[visitorPolicyKey(auth.TenantID, auth.RouteID)]; ok && vp.IsActiveFederated() {
		return fmt.Errorf("%w: capability enrollment is prohibited on federated route", ErrFederatedPolicyRequired)
	}
	pubPol := DefaultPublicationAuthorityPolicy(auth.TenantID, auth.RouteID)
	if m.pubPolicies != nil {
		if p, ok := m.pubPolicies[auth.TenantID+"\x00"+auth.RouteID]; ok && p != nil {
			pubPol = *p
		}
	}
	if ok, bad := ScopeSubset(canonicalScopes, pubPol.EffectiveAllowedScopes()); !ok {
		return fmt.Errorf("%w: scope %q exceeds publication authority policy", ErrInvalidInput, bad)
	}
	if m.enrollments == nil {
		m.enrollments = map[string]*Enrollment{}
	}
	// Parity with SQLite PRIMARY KEY and UNIQUE(cap_hash) (OCL-ENR-007).
	if _, exists := m.enrollments[e.ID]; exists {
		return fmt.Errorf("%w: duplicate enrollment id %q", ErrStoreFault, e.ID)
	}
	now := e.CreatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	openCount := 0
	for _, existing := range m.enrollments {
		if existing.CapHash == e.CapHash {
			return fmt.Errorf("%w: duplicate enrollment capability hash", ErrStoreFault)
		}
		if existing.TenantID == auth.TenantID && existing.RouteID == auth.RouteID &&
			existing.State == EnrollmentStateOpen && existing.RevokedAt == nil && now.Before(existing.ExpiresAt) {
			openCount++
		}
	}
	if openCount >= MaxOpenEnrollmentsPerRoute {
		return ErrEnrollmentQuota
	}
	cp := e
	cp.TenantID = auth.TenantID
	cp.RouteID = auth.RouteID
	cp.OwnerKeyID = auth.OwnerKeyID
	cp.Label = strings.TrimSpace(e.Label)
	cp.AllowedScopes = canonicalScopes
	cp.State = EnrollmentStateOpen
	cp.ClaimedClientID = ""
	cp.CreatedAt = now
	cp.ExpiresAt = e.ExpiresAt.UTC()
	cp.ClaimedAt = nil
	cp.RedeemedAt = nil
	cp.RevokedAt = nil
	m.enrollments[cp.ID] = &cp
	return nil
}

func (m *MemStore) GetEnrollmentByCapHash(capHash, tenant, route string) (*Enrollment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.enrollments {
		if e.CapHash == capHash && e.TenantID == tenant && e.RouteID == route {
			cp := *e
			return &cp, nil
		}
	}
	return nil, ErrEnrollmentNotFound
}

func (m *MemStore) GetEnrollmentByID(id, tenant, route string) (*Enrollment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.enrollments[id]; ok && e.TenantID == tenant && e.RouteID == route {
		cp := *e
		return &cp, nil
	}
	return nil, ErrEnrollmentNotFound
}

func (m *MemStore) ListEnrollments(tenant, route string) ([]Enrollment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Enrollment
	for _, e := range m.enrollments {
		if e.TenantID == tenant && e.RouteID == route {
			out = append(out, *e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemStore) RegisterEnrollmentCandidate(capHash, tenant, route string, c Client, now time.Time) (*Enrollment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if c.ID == "" || c.Tenant != tenant || c.Route != route {
		return nil, fmt.Errorf("%w: invalid candidate client", ErrInvalidInput)
	}
	if _, dup := m.clients[c.ID]; dup {
		return nil, fmt.Errorf("%w: duplicate client id %q", ErrStoreFault, c.ID)
	}
	var enr *Enrollment
	for _, e := range m.enrollments {
		if e.CapHash == capHash && e.TenantID == tenant && e.RouteID == route {
			enr = e
			break
		}
	}
	if enr == nil {
		return nil, ErrEnrollmentNotFound
	}
	if enr.RevokedAt != nil || enr.State == EnrollmentStateRevoked {
		return nil, ErrEnrollmentRevoked
	}
	if enr.State != EnrollmentStateOpen {
		return nil, ErrEnrollmentConsumed
	}
	if !now.UTC().Before(enr.ExpiresAt) {
		return nil, ErrEnrollmentExpired
	}
	if err := m.verifyAgentPublicationAuthorityLocked(PublicationMutationAuthority{TenantID: tenant, RouteID: route, OwnerKeyID: enr.OwnerKeyID}); err != nil {
		return nil, err
	}
	if vp, ok := m.visitorPolicies[visitorPolicyKey(tenant, route)]; ok && vp.IsActiveFederated() {
		return nil, fmt.Errorf("%w: capability enrollment is prohibited on federated route", ErrFederatedPolicyRequired)
	}
	if m.enrollmentCandidates == nil {
		m.enrollmentCandidates = map[string]map[string]bool{}
	}
	if len(m.enrollmentCandidates[enr.ID]) >= MaxProvisionalClientsPerEnrollment {
		return nil, ErrEnrollmentQuota
	}
	// Enforce canonical MaxClientsPerRoute parity.
	routeClients := 0
	for _, cl := range m.clients {
		if cl.Tenant == tenant && cl.Route == route {
			routeClients++
		}
	}
	if routeClients >= MaxClientsPerRoute {
		var victim *Client
		for _, cl := range m.clients {
			if cl.Tenant != tenant || cl.Route != route || cl.RevokedAt != nil {
				continue
			}
			g := m.grants[grantKey(cl.ID, tenant, route)]
			if g != nil && (g.Status == GrantActive || g.Status == GrantRevoked) {
				continue
			}
			if victim == nil || cl.CreatedAt.Before(victim.CreatedAt) || (cl.CreatedAt.Equal(victim.CreatedAt) && cl.ID < victim.ID) {
				victim = cl
			}
		}
		if victim == nil {
			return nil, ErrClientQuota
		}
		delete(m.clients, victim.ID)
		delete(m.grants, grantKey(victim.ID, tenant, route))
		for _, set := range m.enrollmentCandidates {
			delete(set, victim.ID)
		}
	}

	cpClient := c
	if cpClient.ClientMode == "" {
		cpClient.ClientMode = "public"
	}
	m.clients[c.ID] = &cpClient
	m.grants[grantKey(c.ID, tenant, route)] = &Grant{
		ClientID:      c.ID,
		Tenant:        tenant,
		Route:         route,
		Status:        GrantPending,
		CreatedAt:     now.UTC(),
		UpdatedAt:     now.UTC(),
		AllowedScopes: append([]string(nil), enr.AllowedScopes...),
	}
	if m.enrollmentCandidates[enr.ID] == nil {
		m.enrollmentCandidates[enr.ID] = map[string]bool{}
	}
	m.enrollmentCandidates[enr.ID][c.ID] = true
	cp := *enr
	return &cp, nil
}

func (m *MemStore) PrepareEnrollmentAuthCode(capHash, clientID, tenant, route string, code Code, now time.Time) (*Enrollment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if _, dup := m.codes[code.Code]; dup {
		return nil, fmt.Errorf("%w: duplicate authorization code", ErrStoreFault)
	}
	var enr *Enrollment
	for _, e := range m.enrollments {
		if e.CapHash == capHash && e.TenantID == tenant && e.RouteID == route {
			enr = e
			break
		}
	}
	if enr == nil {
		return nil, ErrEnrollmentNotFound
	}
	if enr.RevokedAt != nil || enr.State == EnrollmentStateRevoked {
		return nil, ErrEnrollmentRevoked
	}
	if enr.State != EnrollmentStateOpen {
		return nil, ErrEnrollmentConsumed
	}
	if !now.UTC().Before(enr.ExpiresAt) {
		return nil, ErrEnrollmentExpired
	}
	if err := m.verifyAgentPublicationAuthorityLocked(PublicationMutationAuthority{TenantID: tenant, RouteID: route, OwnerKeyID: enr.OwnerKeyID}); err != nil {
		return nil, err
	}
	if vp, ok := m.visitorPolicies[visitorPolicyKey(tenant, route)]; ok && vp.IsActiveFederated() {
		return nil, fmt.Errorf("%w: capability enrollment is prohibited on federated route", ErrFederatedPolicyRequired)
	}
	if m.enrollmentCandidates == nil || !m.enrollmentCandidates[enr.ID][clientID] {
		return nil, ErrEnrollmentClientMismatch
	}
	cl, ok := m.clients[clientID]
	if !ok || cl.Tenant != tenant || cl.Route != route {
		return nil, ErrEnrollmentClientMismatch
	}
	if cl.RevokedAt != nil {
		return nil, ErrEnrollmentRevoked
	}
	g, gok := m.grants[grantKey(clientID, tenant, route)]
	if !gok || g.Status != GrantPending {
		return nil, ErrInvalidGrant
	}
	pubPol := DefaultPublicationAuthorityPolicy(tenant, route)
	if m.pubPolicies != nil {
		if p, ok := m.pubPolicies[tenant+"\x00"+route]; ok && p != nil {
			pubPol = *p
		}
	}
	reqScopes := ParseScopeString(code.Scope)
	if len(reqScopes) == 0 {
		return nil, fmt.Errorf("%w: empty scope", ErrInvalidGrant)
	}
	if ok, bad := ScopeSubset(reqScopes, enr.AllowedScopes); !ok {
		return nil, fmt.Errorf("%w: scope %q exceeds enrollment authority", ErrInvalidGrant, bad)
	}
	if ok, bad := ScopeSubset(reqScopes, pubPol.EffectiveAllowedScopes()); !ok {
		return nil, fmt.Errorf("%w: scope %q exceeds publication authority", ErrInvalidGrant, bad)
	}
	cpCode := code
	m.codes[code.Code] = &cpCode
	cp := *enr
	return &cp, nil
}

func (m *MemStore) SettleEnrollmentCodeWithOpaqueRefresh(capHash, codeStr, clientID, tenant, route string, refresh *OpaqueRefresh, now time.Time) (*Code, *Enrollment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := now.UTC()
	var enr *Enrollment
	for _, e := range m.enrollments {
		if e.CapHash == capHash && e.TenantID == tenant && e.RouteID == route {
			enr = e
			break
		}
	}
	if enr == nil {
		return nil, nil, ErrEnrollmentNotFound
	}
	if enr.RevokedAt != nil || enr.State == EnrollmentStateRevoked {
		return nil, nil, ErrEnrollmentRevoked
	}
	if enr.State != EnrollmentStateOpen {
		return nil, nil, ErrEnrollmentConsumed
	}
	if !nowUTC.Before(enr.ExpiresAt) {
		return nil, nil, ErrEnrollmentExpired
	}
	if err := m.verifyAgentPublicationAuthorityLocked(PublicationMutationAuthority{TenantID: tenant, RouteID: route, OwnerKeyID: enr.OwnerKeyID}); err != nil {
		return nil, nil, err
	}
	if vp, ok := m.visitorPolicies[visitorPolicyKey(tenant, route)]; ok && vp.IsActiveFederated() {
		return nil, nil, fmt.Errorf("%w: capability enrollment is prohibited on federated route", ErrFederatedPolicyRequired)
	}
	if m.enrollmentCandidates == nil || !m.enrollmentCandidates[enr.ID][clientID] {
		return nil, nil, ErrEnrollmentClientMismatch
	}
	cl, ok := m.clients[clientID]
	if !ok || cl.Tenant != tenant || cl.Route != route {
		return nil, nil, ErrEnrollmentClientMismatch
	}
	if cl.RevokedAt != nil {
		return nil, nil, ErrEnrollmentRevoked
	}
	c, cok := m.codes[codeStr]
	if !cok || c.ClientID != clientID || c.Tenant != tenant || c.Route != route {
		return nil, nil, fmt.Errorf("%w: unknown or mismatched authorization code", ErrInvalidGrant)
	}
	if c.ConsumedAt != nil || !nowUTC.Before(c.ExpiresAt) {
		return nil, nil, fmt.Errorf("%w: authorization code consumed or expired", ErrInvalidGrant)
	}
	g, gok := m.grants[grantKey(clientID, tenant, route)]
	if !gok || g.Status != GrantPending {
		return nil, nil, fmt.Errorf("%w: expected pending provisional grant", ErrInvalidGrant)
	}
	pubPol := DefaultPublicationAuthorityPolicy(tenant, route)
	if m.pubPolicies != nil {
		if p, ok := m.pubPolicies[tenant+"\x00"+route]; ok && p != nil {
			pubPol = *p
		}
	}
	reqScopes := ParseScopeString(c.Scope)
	if len(reqScopes) == 0 {
		return nil, nil, fmt.Errorf("%w: empty scope", ErrInvalidGrant)
	}
	if ok, bad := ScopeSubset(reqScopes, enr.AllowedScopes); !ok {
		return nil, nil, fmt.Errorf("%w: scope %q exceeds enrollment authority", ErrInvalidGrant, bad)
	}
	if ok, bad := ScopeSubset(reqScopes, pubPol.EffectiveAllowedScopes()); !ok {
		return nil, nil, fmt.Errorf("%w: scope %q exceeds publication authority", ErrInvalidGrant, bad)
	}

	// Commit winning enrollment, grant, code, refresh, and revoke competing candidates.
	enr.State = EnrollmentStateRedeemed
	enr.ClaimedClientID = clientID
	enr.ClaimedAt = &nowUTC
	enr.RedeemedAt = &nowUTC

	g.Status = GrantActive
	g.SkipPairing = false
	g.UpdatedAt = nowUTC
	g.Provenance = GrantProvenance{Method: GrantMethodCapabilityEnrollment}
	g.AllowedScopes = reqScopes

	c.ConsumedAt = &nowUTC

	if refresh != nil {
		if m.opaqueRefresh == nil {
			m.opaqueRefresh = map[string]*OpaqueRefresh{}
		}
		cpRef := *refresh
		if strings.TrimSpace(cpRef.FamilyID) == "" {
			cpRef.FamilyID = cpRef.TokenHash
		}
		m.opaqueRefresh[cpRef.TokenHash] = &cpRef
	}

	for lid := range m.enrollmentCandidates[enr.ID] {
		if lid == clientID {
			continue
		}
		for _, oc := range m.codes {
			if oc.ClientID == lid && oc.Tenant == tenant && oc.Route == route && oc.ConsumedAt == nil {
				oc.ConsumedAt = &nowUTC
			}
		}
		if lg, ok := m.grants[grantKey(lid, tenant, route)]; ok {
			lg.Status = GrantRevoked
			lg.SkipPairing = false
			lg.UpdatedAt = nowUTC
		}
		if lcl, ok := m.clients[lid]; ok && lcl.RevokedAt == nil {
			lcl.RevokedAt = &nowUTC
		}
	}
	delete(m.enrollmentCandidates, enr.ID)

	cpCode := *c
	cpEnr := *enr
	return &cpCode, &cpEnr, nil
}

func (m *MemStore) HasActiveEnrolledResource(clientID, tenant, route, capHash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.enrollments {
		if e.CapHash == capHash && e.TenantID == tenant && e.RouteID == route &&
			e.State == EnrollmentStateRedeemed && e.ClaimedClientID == clientID && e.RevokedAt == nil {
			return true, nil
		}
	}
	return false, nil
}

func (m *MemStore) RevokeEnrollmentAuthorized(auth PublicationMutationAuthority, enrollmentID string, now time.Time) (*ClientRevocationResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if err := m.verifyAgentPublicationAuthorityLocked(auth); err != nil {
		return nil, err
	}
	e, ok := m.enrollments[enrollmentID]
	if !ok || e.TenantID != auth.TenantID || e.RouteID != auth.RouteID {
		return nil, ErrEnrollmentNotFound
	}
	t := now.UTC()
	e.State = EnrollmentStateRevoked
	if e.RevokedAt == nil {
		e.RevokedAt = &t
	}
	if m.enrollmentCandidates != nil {
		for cid := range m.enrollmentCandidates[enrollmentID] {
			for _, oc := range m.codes {
				if oc.ClientID == cid && oc.Tenant == auth.TenantID && oc.Route == auth.RouteID && oc.ConsumedAt == nil {
					oc.ConsumedAt = &t
				}
			}
			if lg, ok := m.grants[grantKey(cid, auth.TenantID, auth.RouteID)]; ok {
				lg.Status = GrantRevoked
				lg.SkipPairing = false
				lg.UpdatedAt = t
			}
			if lcl, ok := m.clients[cid]; ok && lcl.RevokedAt == nil {
				lcl.RevokedAt = &t
			}
		}
		delete(m.enrollmentCandidates, enrollmentID)
	}
	out := &ClientRevocationResult{
		ClientID: e.ClaimedClientID,
		TenantID: auth.TenantID,
		RouteID:  auth.RouteID,
	}
	if e.ClaimedClientID != "" {
		for _, r := range m.opaqueRefresh {
			if r.ClientID == e.ClaimedClientID && r.Tenant == auth.TenantID && r.Route == auth.RouteID && r.RevokedAt == nil {
				r.RevokedAt = &t
				out.RevokedOpaqueRefresh++
			}
		}
		if g, ok := m.grants[grantKey(e.ClaimedClientID, auth.TenantID, auth.RouteID)]; ok {
			g.Status = GrantRevoked
			g.SkipPairing = false
			g.UpdatedAt = t
			out.RevokedGrant = true
		}
		if c, ok := m.clients[e.ClaimedClientID]; ok {
			if c.RevokedAt == nil {
				c.RevokedAt = &t
			}
			out.RevokedClient = true
		}
	}
	return out, nil
}

// ReauthorizeEnrollmentAuthorized mirrors the SQLStore transactional
// reauthorization with MemStore semantic parity (OCL-CLOSE-002): previous
// enrollment revocation, bound-credential revocation, quota and scope
// validation, and replacement insertion all happen under one lock so a
// replacement failure leaves the previous enrollment untouched.
func (m *MemStore) ReauthorizeEnrollmentAuthorized(
	auth PublicationMutationAuthority,
	previousID string,
	replacement Enrollment,
	now time.Time,
) (*EnrollmentReplacementResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if err := m.verifyAgentPublicationAuthorityLocked(auth); err != nil {
		return nil, err
	}
	if replacement.ID == "" || replacement.CapHash == "" {
		return nil, fmt.Errorf("%w: replacement enrollment id and cap_hash required", ErrInvalidInput)
	}
	canonicalScopes := NormalizeScopeList(replacement.AllowedScopes)
	if len(canonicalScopes) == 0 {
		return nil, fmt.Errorf("%w: invalid replacement enrollment scopes", ErrInvalidInput)
	}
	if replacement.ExpiresAt.IsZero() || !replacement.ExpiresAt.After(now) {
		return nil, fmt.Errorf("%w: replacement enrollment expiry must be in the future", ErrInvalidInput)
	}
	if err := validateEnrollmentLifetime(now, replacement.ExpiresAt); err != nil {
		return nil, err
	}
	if vp, ok := m.visitorPolicies[visitorPolicyKey(auth.TenantID, auth.RouteID)]; ok && vp.IsActiveFederated() {
		return nil, ErrFederatedPolicyRequired
	}
	if _, exists := m.enrollments[replacement.ID]; exists {
		return nil, fmt.Errorf("%w: duplicate replacement enrollment id", ErrStoreFault)
	}
	for _, existing := range m.enrollments {
		if existing.CapHash == replacement.CapHash {
			return nil, fmt.Errorf("%w: duplicate replacement capability hash", ErrStoreFault)
		}
	}
	prev, ok := m.enrollments[previousID]
	if !ok || prev.TenantID != auth.TenantID || prev.RouteID != auth.RouteID {
		return nil, ErrEnrollmentNotFound
	}
	if prev.State == EnrollmentStateRevoked || prev.RevokedAt != nil {
		return nil, fmt.Errorf("%w: previous enrollment already revoked", ErrEnrollmentRevoked)
	}
	if prev.State != EnrollmentStateOpen && prev.State != EnrollmentStateRedeemed {
		return nil, ErrEnrollmentConsumed
	}
	pubPol := DefaultPublicationAuthorityPolicy(auth.TenantID, auth.RouteID)
	if m.pubPolicies != nil {
		if p, exists := m.pubPolicies[auth.TenantID+"\x00"+auth.RouteID]; exists && p != nil {
			pubPol = *p
		}
	}
	if ok2, bad := ScopeSubset(canonicalScopes, pubPol.EffectiveAllowedScopes()); !ok2 {
		return nil, fmt.Errorf("%w: replacement scope %q exceeds publication authority policy", ErrInvalidInput, bad)
	}
	t := now.UTC()
	openCount := 0
	for _, existing := range m.enrollments {
		if existing.ID != previousID &&
			existing.TenantID == auth.TenantID && existing.RouteID == auth.RouteID &&
			existing.State == EnrollmentStateOpen && existing.RevokedAt == nil &&
			existing.ExpiresAt.After(t) {
			openCount++
		}
	}
	if openCount >= MaxOpenEnrollmentsPerRoute {
		return nil, ErrEnrollmentQuota
	}

	// Resolve every referenced identity before mutation; a corrupt association
	// must not revoke an unrelated tenant or route's client.
	validateBinding := func(cid string) error {
		if c := m.clients[cid]; c != nil && (c.Tenant != auth.TenantID || c.Route != auth.RouteID) {
			return fmt.Errorf("%w: enrollment client binding mismatch", ErrStoreFault)
		}
		return nil
	}
	for cid := range m.enrollmentCandidates[previousID] {
		if err := validateBinding(cid); err != nil {
			return nil, err
		}
	}
	if prev.ClaimedClientID != "" {
		if err := validateBinding(prev.ClaimedClientID); err != nil {
			return nil, err
		}
	}

	revokeCredential := func(cid string) (nRefresh int, nGrant bool, nClient bool) {
		for _, r := range m.opaqueRefresh {
			if r.ClientID == cid && r.Tenant == auth.TenantID && r.Route == auth.RouteID && r.RevokedAt == nil {
				tt := t
				r.RevokedAt = &tt
				nRefresh++
			}
		}
		if g, gok := m.grants[grantKey(cid, auth.TenantID, auth.RouteID)]; gok {
			g.Status = GrantRevoked
			g.SkipPairing = false
			g.UpdatedAt = t
			nGrant = true
		}
		if c, cok := m.clients[cid]; cok && c.RevokedAt == nil {
			tt := t
			c.RevokedAt = &tt
			nClient = true
		}
		return
	}

	var out EnrollmentReplacementResult
	out.PreviousEnrollmentID = previousID
	out.ReplacementID = replacement.ID
	out.ClientID = prev.ClaimedClientID
	out.TenantID = auth.TenantID
	out.RouteID = auth.RouteID

	if m.enrollmentCandidates != nil {
		for cid := range m.enrollmentCandidates[previousID] {
			for _, oc := range m.codes {
				if oc.ClientID == cid && oc.Tenant == auth.TenantID && oc.Route == auth.RouteID && oc.ConsumedAt == nil {
					tt := t
					oc.ConsumedAt = &tt
				}
			}
			nR, nG, nC := revokeCredential(cid)
			out.RevokedOpaqueRefresh += nR
			out.RevokedGrant = out.RevokedGrant || nG
			out.RevokedClient = out.RevokedClient || nC
		}
	}
	if prev.ClaimedClientID != "" {
		nR, nG, nC := revokeCredential(prev.ClaimedClientID)
		out.RevokedOpaqueRefresh += nR
		out.RevokedGrant = out.RevokedGrant || nG
		out.RevokedClient = out.RevokedClient || nC
	}

	prev.State = EnrollmentStateRevoked
	prev.RevokedAt = &t
	delete(m.enrollmentCandidates, previousID)
	cp := replacement
	cp.TenantID = auth.TenantID
	cp.RouteID = auth.RouteID
	cp.OwnerKeyID = auth.OwnerKeyID
	cp.Label = strings.TrimSpace(replacement.Label)
	cp.AllowedScopes = canonicalScopes
	cp.State = EnrollmentStateOpen
	cp.ClaimedClientID = ""
	cp.CreatedAt = t
	cp.ExpiresAt = replacement.ExpiresAt.UTC()
	cp.ClaimedAt = nil
	cp.RedeemedAt = nil
	cp.RevokedAt = nil
	m.enrollments[cp.ID] = &cp
	return &out, nil
}

func (m *MemStore) PruneExpiredEnrollmentState(now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	pruned := 0
	for enrID, cands := range m.enrollmentCandidates {
		e := m.enrollments[enrID]
		if e == nil || e.State != EnrollmentStateOpen || now.UTC().Before(e.ExpiresAt) {
			continue
		}
		for cid := range cands {
			if g, ok := m.grants[grantKey(cid, e.TenantID, e.RouteID)]; ok && g.Status == GrantPending {
				delete(m.grants, grantKey(cid, e.TenantID, e.RouteID))
			}
			if cl, ok := m.clients[cid]; ok && cl.RevokedAt == nil {
				if _, hasGrant := m.grants[grantKey(cid, e.TenantID, e.RouteID)]; !hasGrant {
					delete(m.clients, cid)
				}
			}
			pruned++
		}
		delete(m.enrollmentCandidates, enrID)
	}
	return pruned, nil
}
