package authz

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestR31AuthorizationProjectionRequiresBoundAuthority(t *testing.T) {
	now := time.Now().UTC()
	e := Enrollment{ID: "enr", TenantID: "tenant", RouteID: "route", State: EnrollmentStateRedeemed, ClaimedClientID: "client", ExpiresAt: now.Add(-time.Hour)}
	c := &Client{ID: "client", Tenant: "tenant", Route: "route", ClientMode: "public"}
	g := &Grant{ClientID: "client", Tenant: "tenant", Route: "route", Status: GrantActive, Provenance: GrantProvenance{Method: GrantMethodCapabilityEnrollment}}
	policy := DefaultPublicationAuthorityPolicy("tenant", "route")
	if got := ProjectAuthorizationState(e, now, c, g, &policy); got != AuthzStateAuthorized {
		t.Fatalf("valid expired invitation: %s", got)
	}
	if got := ProjectAuthorizationState(e, now, c, g, nil); got != AuthzStateUnverified {
		t.Fatalf("missing policy: %s", got)
	}
	denied := policy
	denied.AllowedScopes = []string{"offline_access"}
	if got := ProjectAuthorizationState(e, now, c, g, &denied); got == AuthzStateAuthorized {
		t.Fatalf("policy denied scope: %s", got)
	}
	pruned := *g
	pruned.AllowedScopes = []string{NoGrantScopesSentinel}
	if got := ProjectAuthorizationState(e, now, c, &pruned, &policy); got == AuthzStateAuthorized {
		t.Fatalf("pruned grant: %s", got)
	}

	if got := ProjectAuthorizationState(e, now, nil, g, &policy); got != AuthzStateUnverified {
		t.Fatalf("missing client: %s", got)
	}
	if got := ProjectAuthorizationState(e, now, c, nil, &policy); got != AuthzStateUnverified {
		t.Fatalf("missing grant: %s", got)
	}
	bad := *g
	bad.Route = "other"
	if got := ProjectAuthorizationState(e, now, c, &bad, &policy); got == AuthzStateAuthorized {
		t.Fatal("wrong route authorized")
	}
	bad = *g
	bad.Status = GrantPending
	if got := ProjectAuthorizationState(e, now, c, &bad, &policy); got != AuthzStateReauthorizationRequired {
		t.Fatalf("pending: %s", got)
	}
	bad.Status = GrantRevoked
	if got := ProjectAuthorizationState(e, now, c, &bad, &policy); got != AuthzStateRevoked {
		t.Fatalf("revoked: %s", got)
	}
}

func TestR31ReplacementCollisionPreservesCandidates(t *testing.T) {
	m := NewMemStore()
	a := PublicationMutationAuthority{TenantID: "t", RouteID: "r", OwnerKeyID: "key"}
	m.SetAgentKeyStatus(a.OwnerKeyID, a.TenantID, true, nil)
	m.SetPublicationAuthority(a.TenantID, a.RouteID, a.OwnerKeyID, true, false)
	now := time.Now().UTC()
	e := Enrollment{ID: "old", CapHash: "old-hash", AllowedScopes: []string{"mcp:tools"}, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := m.CreateEnrollmentAuthorized(a, e); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RegisterEnrollmentCandidate(e.CapHash, a.TenantID, a.RouteID, Client{ID: "candidate", Tenant: a.TenantID, Route: a.RouteID}, now); err != nil {
		t.Fatal(err)
	}
	other := e
	other.ID = "other"
	other.CapHash = "other-hash"
	if err := m.CreateEnrollmentAuthorized(a, other); err != nil {
		t.Fatal(err)
	}
	for _, repl := range []Enrollment{{ID: "other", CapHash: "unique"}, {ID: "unique", CapHash: "other-hash"}} {
		repl.AllowedScopes = []string{"mcp:tools"}
		repl.ExpiresAt = now.Add(time.Hour)
		if _, err := m.ReauthorizeEnrollmentAuthorized(a, e.ID, repl, now); !errors.Is(err, ErrStoreFault) {
			t.Fatalf("collision: %v", err)
		}
		if !m.enrollmentCandidates[e.ID]["candidate"] {
			t.Fatal("candidate association lost")
		}
		if got, _ := m.GetEnrollmentByID(e.ID, a.TenantID, a.RouteID); got.State != EnrollmentStateOpen || got.RevokedAt != nil {
			t.Fatalf("predecessor changed: %+v", got)
		}
		if c, _ := m.GetClient("candidate"); c.RevokedAt != nil {
			t.Fatal("candidate revoked")
		}
	}
	code := Code{Code: "retained-code", ClientID: "candidate", Tenant: a.TenantID, Route: a.RouteID, Scope: "mcp:tools", ExpiresAt: now.Add(time.Minute)}
	if _, err := m.PrepareEnrollmentAuthCode(e.CapHash, "candidate", a.TenantID, a.RouteID, code, now); err != nil {
		t.Fatalf("prepare after failed replacement: %v", err)
	}
	if _, _, err := m.SettleEnrollmentCodeWithOpaqueRefresh(e.CapHash, code.Code, "candidate", a.TenantID, a.RouteID, nil, now); err != nil {
		t.Fatalf("redeem after failed replacement: %v", err)
	}

}

func TestR31ActivityRejectsUnboundAndInvalidTime(t *testing.T) {
	now := time.Now().UTC()
	e := Enrollment{TenantID: "t", RouteID: "r", State: EnrollmentStateRedeemed, ClaimedClientID: "c"}
	o := HostObservation{TenantID: "t", RouteID: "r", ClientID: "c", Stage: StageClientMCPObserved, MCPOpKind: MCPOpKindToolsCall, TransportStatus: "ok", ResultCategory: "ok", ObservedAt: now}
	for _, bad := range []HostObservation{
		func() HostObservation { x := o; x.ObservedAt = time.Time{}; return x }(),
		func() HostObservation { x := o; x.ObservedAt = now.Add(time.Second); return x }(),
		func() HostObservation { x := o; x.RouteID = "other"; return x }(),
		func() HostObservation { x := o; x.Stage = StageClientAuthorized; return x }(),
		func() HostObservation { x := o; x.TransportStatus = "error"; return x }(),
	} {
		if got := ProjectActivityState(e, []HostObservation{bad}, now); got != ActivityStateUnobserved {
			t.Fatalf("bad evidence: %s", got)
		}
	}
}

func TestR31EnrollmentOwnerRequiredForEveryMutation(t *testing.T) {
	sqlStore, auth := setupReplacementTestDB(t)
	mem := NewMemStore()
	mem.SetAgentKeyStatus(auth.OwnerKeyID, auth.TenantID, true, nil)
	mem.SetPublicationAuthority(auth.TenantID, auth.RouteID, auth.OwnerKeyID, true, false)
	type enrollmentStore interface {
		CreateEnrollmentAuthorized(PublicationMutationAuthority, Enrollment) error
		ReauthorizeEnrollmentAuthorized(PublicationMutationAuthority, string, Enrollment, time.Time) (*EnrollmentReplacementResult, error)
		RevokeEnrollmentAuthorized(PublicationMutationAuthority, string, time.Time) (*ClientRevocationResult, error)
	}
	for _, tc := range []struct {
		name string
		st   enrollmentStore
	}{{"sql", sqlStore}, {"mem", mem}} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC()
			e := Enrollment{ID: "owner-" + tc.name, CapHash: "hash-" + tc.name, AllowedScopes: []string{"mcp:tools"}, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
			if err := tc.st.CreateEnrollmentAuthorized(auth, e); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"", "unknown"} {
				bad := auth
				bad.OwnerKeyID = key
				fresh := e
				fresh.ID += "-new"
				fresh.CapHash += "-new"
				if err := tc.st.CreateEnrollmentAuthorized(bad, fresh); !errors.Is(err, ErrAuthorityRevoked) {
					t.Fatalf("create key %q: %v", key, err)
				}
				if _, err := tc.st.ReauthorizeEnrollmentAuthorized(bad, e.ID, fresh, now); !errors.Is(err, ErrAuthorityRevoked) {
					t.Fatalf("replace key %q: %v", key, err)
				}
				if _, err := tc.st.RevokeEnrollmentAuthorized(bad, e.ID, now); !errors.Is(err, ErrAuthorityRevoked) {
					t.Fatalf("revoke key %q: %v", key, err)
				}
			}
		})
	}
}

func TestR31ConcurrentReplacementHasOneWinner(t *testing.T) {
	sqlStore, auth := setupReplacementTestDB(t)
	mem := NewMemStore()
	mem.SetAgentKeyStatus(auth.OwnerKeyID, auth.TenantID, true, nil)
	mem.SetPublicationAuthority(auth.TenantID, auth.RouteID, auth.OwnerKeyID, true, false)
	type replacementStore interface {
		CreateEnrollmentAuthorized(PublicationMutationAuthority, Enrollment) error
		ReauthorizeEnrollmentAuthorized(PublicationMutationAuthority, string, Enrollment, time.Time) (*EnrollmentReplacementResult, error)
	}
	for _, tc := range []struct {
		name string
		st   replacementStore
	}{{"sql", sqlStore}, {"mem", mem}} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC()
			e := Enrollment{ID: "race-" + tc.name, CapHash: "race-hash-" + tc.name, AllowedScopes: []string{"mcp:tools"}, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
			if err := tc.st.CreateEnrollmentAuthorized(auth, e); err != nil {
				t.Fatal(err)
			}
			start := make(chan struct{})
			results := make(chan error, 2)
			var wg sync.WaitGroup
			for _, suffix := range []string{"a", "b"} {
				wg.Add(1)
				go func(suffix string) {
					defer wg.Done()
					<-start
					repl := e
					repl.ID += suffix
					repl.CapHash += suffix
					_, err := tc.st.ReauthorizeEnrollmentAuthorized(auth, e.ID, repl, now)
					results <- err
				}(suffix)
			}
			close(start)
			wg.Wait()
			close(results)
			wins := 0
			for err := range results {
				if err == nil {
					wins++
				}
			}
			if wins != 1 {
				t.Fatalf("got %d winners", wins)
			}
		})
	}
}

func TestR31MemAgentScopeAndRevocationParity(t *testing.T) {
	m := NewMemStore()
	a := PublicationMutationAuthority{TenantID: "t", RouteID: "r", OwnerKeyID: "key"}
	m.SetAgentKeyStatus(a.OwnerKeyID, a.TenantID, true, nil)
	m.SetPublicationAuthority(a.TenantID, a.RouteID, a.OwnerKeyID, true, false)
	now := time.Now().UTC()
	id, _, hash, _ := MintAgentCredential()
	_, err := m.CreateAgentCredentialAuthorized(a, AgentCredentialIssuance{Credential: AgentCredential{ID: id, SecretHash: hash, ExpiresAt: now.Add(time.Hour)}, Client: Client{ID: "agent", Tenant: "t", Route: "r", ClientMode: ClientModeAgent}}, now)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := m.GetGrant("agent", "t", "r")
	if _, err := m.SetGrantAllowedScopesAuthorized(a, "agent", []string{"mcp:tools"}); err == nil {
		t.Fatal("agent grant mutation succeeded")
	}
	after, _ := m.GetGrant("agent", "t", "r")
	if !after.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatal("rejected mutation changed grant timestamp")
	}
	out, err := m.RevokeClientAuthority(a, "agent")
	if err != nil || out.RevokedAgentCredentials != 1 {
		t.Fatalf("revoke: %+v %v", out, err)
	}
	cred, err := m.GetAgentCredential(id, "t", "r")
	if err != nil || cred.RevokedAt == nil {
		t.Fatalf("credential not revoked: %+v %v", cred, err)
	}
	again, err := m.RevokeClientAuthority(a, "agent")
	if err != nil || again.RevokedAgentCredentials != 0 {
		t.Fatalf("repeat revoke: %+v %v", again, err)
	}
}

func TestR31MemEnrollmentCandidateRequiresLiveOwner(t *testing.T) {
	m := NewMemStore()
	a := PublicationMutationAuthority{TenantID: "t", RouteID: "r", OwnerKeyID: "key"}
	m.SetAgentKeyStatus(a.OwnerKeyID, a.TenantID, true, nil)
	m.SetPublicationAuthority(a.TenantID, a.RouteID, a.OwnerKeyID, true, false)
	now := time.Now().UTC()
	e := Enrollment{ID: "old", CapHash: "hash", AllowedScopes: []string{"mcp:tools"}, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := m.CreateEnrollmentAuthorized(a, e); err != nil {
		t.Fatal(err)
	}
	m.SetAgentKeyStatus(a.OwnerKeyID, a.TenantID, false, nil)
	if _, err := m.RegisterEnrollmentCandidate(e.CapHash, a.TenantID, a.RouteID, Client{ID: "candidate", Tenant: "t", Route: "r"}, now); !errors.Is(err, ErrAuthorityRevoked) {
		t.Fatalf("candidate registration: %v", err)
	}
	if _, err := m.GetClient("candidate"); err == nil {
		t.Fatal("rejected registration persisted client")
	}
}

func TestR31MemAgentIdentityReportsNewRevocations(t *testing.T) {
	m := NewMemStore()
	a := PublicationMutationAuthority{TenantID: "t", RouteID: "r", OwnerKeyID: "key"}
	m.SetAgentKeyStatus(a.OwnerKeyID, a.TenantID, true, nil)
	m.SetPublicationAuthority(a.TenantID, a.RouteID, a.OwnerKeyID, true, false)
	now := time.Now().UTC()
	id, _, hash, _ := MintAgentCredential()
	_, err := m.CreateAgentCredentialAuthorized(a, AgentCredentialIssuance{Credential: AgentCredential{ID: id, SecretHash: hash, ExpiresAt: now.Add(time.Hour)}, Client: Client{ID: "agent", Tenant: "t", Route: "r", ClientMode: ClientModeAgent}}, now)
	if err != nil {
		t.Fatal(err)
	}
	tombTime := now.Add(-time.Hour)
	m.agentCredentials["tomb"] = &memAgentCredential{AgentCredential: AgentCredential{ID: "tomb", ClientID: "agent", TenantID: "t", RouteID: "r", RevokedAt: &tombTime}}
	m.agentCredentials["unrelated"] = &memAgentCredential{AgentCredential: AgentCredential{ID: "unrelated", ClientID: "other", TenantID: "t", RouteID: "r"}}
	m.agentCredentials["foreign"] = &memAgentCredential{AgentCredential: AgentCredential{ID: "foreign", ClientID: "agent", TenantID: "other", RouteID: "r"}}
	first, err := m.RevokeAgentIdentityAuthorized(a, "agent", now)
	if err != nil || first.RevokedAgentCredentials != 1 {
		t.Fatalf("first revoke: %+v %v", first, err)
	}
	second, err := m.RevokeAgentIdentityAuthorized(a, "agent", now.Add(time.Second))
	if err != nil || second.RevokedAgentCredentials != 0 {
		t.Fatalf("repeat revoke: %+v %v", second, err)
	}
	if m.agentCredentials["unrelated"].RevokedAt != nil || m.agentCredentials["foreign"].RevokedAt != nil || !m.agentCredentials["tomb"].RevokedAt.Equal(tombTime) {
		t.Fatal("unrelated or pre-revoked credentials changed")
	}
	c, err := m.GetAgentCredential(id, "t", "r")
	if err != nil || c.RevokedAt == nil || !c.RevokedAt.Equal(now) {
		t.Fatalf("revocation timestamp: %+v %v", c, err)
	}
}

func TestR31MemReplacementRejectsForeignCandidateBinding(t *testing.T) {
	m := NewMemStore()
	a := PublicationMutationAuthority{TenantID: "t", RouteID: "r", OwnerKeyID: "key"}
	m.SetAgentKeyStatus(a.OwnerKeyID, a.TenantID, true, nil)
	m.SetPublicationAuthority(a.TenantID, a.RouteID, a.OwnerKeyID, true, false)
	now := time.Now().UTC()
	e := Enrollment{ID: "old", CapHash: "hash", AllowedScopes: []string{"mcp:tools"}, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := m.CreateEnrollmentAuthorized(a, e); err != nil {
		t.Fatal(err)
	}
	m.clients["foreign"] = &Client{ID: "foreign", Tenant: "other", Route: "r"}
	m.enrollmentCandidates = map[string]map[string]bool{"old": {"foreign": true}}
	replacement := e
	replacement.ID = "new"
	replacement.CapHash = "new-hash"
	if _, err := m.ReauthorizeEnrollmentAuthorized(a, e.ID, replacement, now); !errors.Is(err, ErrStoreFault) {
		t.Fatalf("foreign binding: %v", err)
	}
	if m.clients["foreign"].RevokedAt != nil || m.enrollments["old"].State != EnrollmentStateOpen || !m.enrollmentCandidates["old"]["foreign"] {
		t.Fatal("invalid replacement mutated authority")
	}
}

func TestR31ReplacementLifetimeAndLifecycleParity(t *testing.T) {
	sqlStore, auth := setupReplacementTestDB(t)
	mem := NewMemStore()
	mem.SetAgentKeyStatus(auth.OwnerKeyID, auth.TenantID, true, nil)
	mem.SetPublicationAuthority(auth.TenantID, auth.RouteID, auth.OwnerKeyID, true, false)
	type enrollmentStore interface {
		CreateEnrollmentAuthorized(PublicationMutationAuthority, Enrollment) error
		ReauthorizeEnrollmentAuthorized(PublicationMutationAuthority, string, Enrollment, time.Time) (*EnrollmentReplacementResult, error)
		GetEnrollmentByID(string, string, string) (*Enrollment, error)
	}
	cases := []struct {
		name string
		ttl  time.Duration
		ok   bool
	}{{"too-short", MinEnrollmentTTL - time.Nanosecond, false}, {"minimum", MinEnrollmentTTL, true}, {"maximum", MaxEnrollmentTTL, true}, {"too-long", MaxEnrollmentTTL + time.Nanosecond, false}}
	for _, backend := range []struct {
		name string
		st   enrollmentStore
	}{{"sql", sqlStore}, {"mem", mem}} {
		for _, tc := range cases {
			t.Run(backend.name+"/"+tc.name, func(t *testing.T) {
				now := time.Now().UTC()
				oldTime := now.Add(-48 * time.Hour)
				id := "old-" + backend.name + "-" + tc.name
				original := Enrollment{ID: id, CapHash: "hash-" + id, AllowedScopes: []string{"mcp:tools"}, CreatedAt: oldTime, ExpiresAt: oldTime.Add(time.Hour)}
				if err := backend.st.CreateEnrollmentAuthorized(auth, original); err != nil {
					t.Fatal(err)
				}
				historical := now.Add(-24 * time.Hour)
				replacement := Enrollment{ID: "new-" + id, CapHash: "new-hash-" + id, AllowedScopes: []string{"mcp:tools"}, CreatedAt: historical, ExpiresAt: now.Add(tc.ttl), State: EnrollmentStateRedeemed, ClaimedClientID: "historical", ClaimedAt: &historical, RedeemedAt: &historical, RevokedAt: &historical}
				_, err := backend.st.ReauthorizeEnrollmentAuthorized(auth, id, replacement, now)
				if (err == nil) != tc.ok {
					t.Fatalf("ttl %v: %v", tc.ttl, err)
				}
				prev, err := backend.st.GetEnrollmentByID(id, auth.TenantID, auth.RouteID)
				if err != nil {
					t.Fatal(err)
				}
				if !tc.ok {
					if prev.State != EnrollmentStateOpen || prev.RevokedAt != nil {
						t.Fatalf("rejected replacement changed predecessor: %+v", prev)
					}
					return
				}
				next, err := backend.st.GetEnrollmentByID(replacement.ID, auth.TenantID, auth.RouteID)
				if err != nil {
					t.Fatal(err)
				}
				if prev.State != EnrollmentStateRevoked || next.State != EnrollmentStateOpen || !next.CreatedAt.Equal(now) || next.ClaimedClientID != "" || next.ClaimedAt != nil || next.RedeemedAt != nil || next.RevokedAt != nil {
					t.Fatalf("incorrect replacement lifecycle: prev=%+v next=%+v", prev, next)
				}
			})
		}
	}
}

func TestR31ActivitySuccessTieIsDeterministic(t *testing.T) {
	now := time.Now().UTC()
	e := Enrollment{TenantID: "t", RouteID: "r", State: EnrollmentStateRedeemed, ClaimedClientID: "c"}
	base := HostObservation{TenantID: "t", RouteID: "r", ClientID: "c", Stage: StageClientMCPObserved, TransportStatus: "ok", ResultCategory: "ok", ObservedAt: now}
	init := base
	init.MCPOpKind = MCPOpKindInitialize
	call := base
	call.MCPOpKind = MCPOpKindToolsCall
	for _, observations := range [][]HostObservation{{init, call}, {call, init}} {
		if got := ProjectActivityState(e, observations, now); got != ActivityStateOperational {
			t.Fatalf("success tie: %s", got)
		}
	}
}

func TestR31MemEnrollmentRejectsInvalidOwnerStates(t *testing.T) {
	now := time.Now().UTC()
	for _, state := range []string{"wrong-tenant", "inactive", "revoked", "wrong-owner", "revoked-publication"} {
		t.Run(state, func(t *testing.T) {
			m := NewMemStore()
			a := PublicationMutationAuthority{TenantID: "t", RouteID: "r", OwnerKeyID: "key"}
			tenant := "t"
			active := true
			var revoked *time.Time
			owner := "key"
			pubRevoked := false
			switch state {
			case "wrong-tenant":
				tenant = "other"
			case "inactive":
				active = false
			case "revoked":
				revoked = &now
			case "wrong-owner":
				owner = "other"
			case "revoked-publication":
				pubRevoked = true
			}
			m.SetAgentKeyStatus(a.OwnerKeyID, tenant, active, revoked)
			m.SetPublicationAuthority(a.TenantID, a.RouteID, owner, true, pubRevoked)
			e := Enrollment{ID: "e", CapHash: "h", AllowedScopes: []string{"mcp:tools"}, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
			if err := m.CreateEnrollmentAuthorized(a, e); err == nil {
				t.Fatal("invalid authority issued enrollment")
			}
			if len(m.enrollments) != 0 {
				t.Fatal("rejected issuance changed state")
			}
		})
	}
}
