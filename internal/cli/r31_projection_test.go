package cli

import (
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
)

func TestR31PrivateConnectionViewAuthorityAndActions(t *testing.T) {
	now := time.Now().UTC()
	e := authz.Enrollment{ID: "e", TenantID: "t", RouteID: "r", State: authz.EnrollmentStateRedeemed, ClaimedClientID: "c", ExpiresAt: now.Add(-time.Hour)}
	o := authz.HostObservation{TenantID: "t", RouteID: "r", ClientID: "c", Stage: authz.StageClientMCPObserved, MCPOpKind: authz.MCPOpKindToolsCall, TransportStatus: "ok", ResultCategory: "ok", ObservedAt: now}
	v := buildPrivateConnectionView(e, authz.AuthzStateAuthorized, []authz.HostObservation{o}, now)
	if v.LifecycleState != "Operational" || !v.CanReauthorize || !v.CanRevoke {
		t.Fatalf("authorized view: %+v", v)
	}
	v = buildPrivateConnectionView(e, "", []authz.HostObservation{o}, now)
	if v.AuthorizationState != authz.AuthzStateUnverified || v.LifecycleState != authz.AuthzStateUnverified {
		t.Fatalf("older relay: %+v", v)
	}
	e.State = authz.EnrollmentStateRevoked
	v = buildPrivateConnectionView(e, authz.AuthzStateAuthorized, nil, now)
	if v.AuthorizationState != authz.AuthzStateRevoked || v.CanReauthorize || v.CanRevoke {
		t.Fatalf("withdrawn: %+v", v)
	}
}

func TestR31AgentLifetimeValidation(t *testing.T) {
	ptr := func(n int64) *int64 { return &n }
	for _, tc := range []struct {
		ttl, days *int64
		valid     bool
	}{
		{nil, nil, true}, {ptr(0), nil, false}, {ptr(-1), nil, false}, {ptr(59), nil, false}, {ptr(60), nil, true}, {ptr(31536000), nil, true}, {ptr(31536001), nil, false},
		{nil, ptr(1), true}, {nil, ptr(365), true}, {nil, ptr(366), false}, {ptr(0), ptr(1), false},
	} {
		if err := (agentLifetimeOptions{TTLSeconds: tc.ttl, ExpiresInDays: tc.days}).validate(); (err == nil) != tc.valid {
			t.Fatalf("ttl=%v days=%v: %v", tc.ttl, tc.days, err)
		}
	}
}

func TestR31AgentStatusDoesNotInventActive(t *testing.T) {
	now := time.Now().UTC()
	c := authz.AgentCredential{ExpiresAt: now.Add(time.Hour)}
	for _, status := range []string{"", "unknown", "unexpected"} {
		if got := agentCredentialStatus(c, status, now); got != "unknown" {
			t.Fatalf("%q: %q", status, got)
		}
	}
	for _, status := range []string{"active", "expired", "revoked", "identity_revoked", "policy_denied"} {
		if got := agentCredentialStatus(c, status, now); got != status {
			t.Fatalf("%q: %q", status, got)
		}
	}
}
