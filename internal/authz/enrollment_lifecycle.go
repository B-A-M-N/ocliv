package authz

import (
	"sort"
	"time"
)

// Connection authorization dimension (OCL-CLOSE-003): durable enrollment
// authority state. Separate from the activity dimension — never merged into
// one ambiguous enum. The UI may summarize both.
const (
	AuthzStateAwaitingConnection      = "Awaiting connection"
	AuthzStateAuthorized              = "Authorized"
	AuthzStateRevoked                 = "Revoked"
	AuthzStateExpired                 = "Expired"
	AuthzStateReauthorizationRequired = "Reauthorization required"
	// AuthzStateUnverified means the caller could not verify effective
	// authority (missing client/grant evidence or an older relay without the
	// authoritative projection, OCL-R29-009). Missing authority information
	// is never reported as authorized.
	AuthzStateUnverified = "Unverified"
)

// Connection activity dimension (OCL-CLOSE-003): externally observed client
// activity. Historical or stale observations do not upgrade current state;
// a connection that worked yesterday is not reported operational today.
const (
	ActivityStateUnobserved  = "Unobserved"
	ActivityStateInitialized = "Initialized"
	ActivityStateOperational = "Operational"
	ActivityStateOffline     = "Offline"
)

// MCPActivityFreshness bounds how long a past successful MCP operation keeps
// reporting an activity state other than Unobserved. Beyond this window the
// activity dimension returns to Unobserved: last month's tool call is not
// evidence the connection works now.
const MCPActivityFreshness = 24 * time.Hour

// ProjectAuthorizationState derives the durable authorization dimension:
// authority the operator granted and its withdrawal/expiry. It never depends
// on observed client activity.
//
// OCL-R28-012: a redeemed enrollment is NOT automatically authorized. When
// the underlying client or grant state is available and shows withdrawal
// (revoked client, revoked grant, or a revoked_at on the claimed client), the
// projection reports revoked/withdrawn — activity and historical success
// never substitute for live authority. An authorized projection also requires
// matching publication policy evidence that permits the effective MCP scope.
func ProjectAuthorizationState(enr Enrollment, now time.Time, client *Client, grant *Grant, policy *PublicationAuthorityPolicy) string {
	if enr.RevokedAt != nil || enr.State == EnrollmentStateRevoked {
		return AuthzStateRevoked
	}
	if enr.State == EnrollmentStateRedeemed {
		if client != nil && client.RevokedAt != nil {
			return AuthzStateRevoked
		}
		if grant != nil && grant.Status == GrantRevoked {
			return AuthzStateRevoked
		}
		if client == nil || grant == nil {
			return AuthzStateUnverified
		}
		if enr.ClaimedClientID == "" || client.ID != enr.ClaimedClientID || client.Tenant != enr.TenantID || client.Route != enr.RouteID ||
			grant.ClientID != enr.ClaimedClientID || grant.Tenant != enr.TenantID || grant.Route != enr.RouteID ||
			(client.ClientMode != "" && client.ClientMode != "public") || grant.Provenance.Method != GrantMethodCapabilityEnrollment {
			return AuthzStateUnverified
		}
		if grant.Status != GrantActive {
			return AuthzStateReauthorizationRequired
		}
		if policy == nil || policy.TenantID != enr.TenantID || policy.RouteID != enr.RouteID {
			return AuthzStateUnverified
		}
		if err := ValidateScopeAuthority("mcp:tools", grant, policy); err != nil {
			return AuthzStateReauthorizationRequired
		}
		return AuthzStateAuthorized
	}
	if !now.UTC().Before(enr.ExpiresAt) {
		return AuthzStateExpired
	}
	return AuthzStateAwaitingConnection
}

// ProjectActivityState derives the observed activity dimension from
// evidence-backed host observations (OCL-CLOSE-003). Rules:
//   - Only a SUCCESSFUL tools/call observation proves "Operational"; a
//     successful initialize proves at most "Initialized".
//   - The relay records result_category "ok" only for a valid JSON-RPC
//     success envelope; malformed or empty HTTP 200 responses are recorded
//     as protocol errors and never count.
//   - Observations older than MCPActivityFreshness (or from a synthetic
//     probe / another client) are not current evidence; historical success
//     never outweighs a later authentication rejection, which surfaces as
//     "Offline" while the authorization dimension stays durable.
//   - Unredeemed or revoked enrollments have no external activity.
//
// OCL-R28-012: evaluation is timestamp-ordered, not iteration-ordered. The
// NEWEST observation (by ObservedAt, ties broken deterministically) decides
// the current activity; a denial only suppresses success that is OLDER than
// the denial. Success newer than a denial reports the proven success level.
// Observation slice order never affects the result.
func ProjectActivityState(enr Enrollment, obs []HostObservation, now time.Time) string {
	if enr.State != EnrollmentStateRedeemed {
		return ActivityStateUnobserved
	}
	// Collect the eligible, fresh observations, then evaluate them newest
	// first so slice order cannot change the projection.
	type eligible struct {
		o     HostObservation
		order int // descending ObservedAt; stable index breaks ties
	}
	var evs []eligible
	for i, o := range obs {
		if enr.ClaimedClientID == "" || o.ClientID != enr.ClaimedClientID || o.TenantID != enr.TenantID || o.RouteID != enr.RouteID || o.IsSynthetic {
			continue
		}
		if o.Stage != StageClientMCPObserved && o.Stage != StageClientAuthorized {
			continue
		}
		// An authorization success is not an MCP operation, and a failed
		// transport cannot prove a successful tool call.
		if o.ResultCategory == "ok" && (o.Stage != StageClientMCPObserved || o.TransportStatus != "ok") {
			continue
		}
		if o.ObservedAt.IsZero() || o.ObservedAt.After(now.UTC()) || now.UTC().Sub(o.ObservedAt) > MCPActivityFreshness {
			continue
		}
		evs = append(evs, eligible{o: o, order: i})
	}
	sort.SliceStable(evs, func(a, b int) bool {
		if !evs[a].o.ObservedAt.Equal(evs[b].o.ObservedAt) {
			return evs[a].o.ObservedAt.After(evs[b].o.ObservedAt)
		}
		// When successes share a timestamp, use a stable evidence precedence:
		// tools/call proves more than initialization or discovery.
		rank := func(o HostObservation) int {
			switch o.MCPOpKind {
			case MCPOpKindToolsCall:
				return 2
			case MCPOpKindInitialize, MCPOpKindToolsList:
				return 1
			}
			return 0
		}
		if rank(evs[a].o) != rank(evs[b].o) {
			return rank(evs[a].o) > rank(evs[b].o)
		}
		return evs[a].order < evs[b].order
	})
	// A denial at the exact newest timestamp is unorderable evidence; the
	// projection fails closed: such a tie always reports Offline, whichever
	// way the input is shuffled.
	var newestDenial *time.Time
	for _, ev := range evs {
		if ev.o.ResultCategory == "denied" || ev.o.ResultCategory == "unauthorized" {
			tt := ev.o.ObservedAt
			if newestDenial == nil || tt.After(*newestDenial) {
				newestDenial = &tt
			}
			break // evs are newest-first: first denial is the newest
		}
	}
	for _, ev := range evs {
		o := ev.o
		switch o.ResultCategory {
		case "denied", "unauthorized":
			// The newest observation is a current authentication rejection:
			// the connection is not operational right now, regardless of
			// any older success.
			return ActivityStateOffline
		case "ok":
			// Newest observation is success; it reports its own proven
			// level — but a denial at the EXACT same timestamp (unorderable
			// evidence) fails closed as a rejection.
			if newestDenial != nil && ev.o.ObservedAt.Equal(*newestDenial) {
				return ActivityStateOffline
			}
			switch o.MCPOpKind {
			case MCPOpKindToolsCall:
				return ActivityStateOperational
			case MCPOpKindInitialize, MCPOpKindToolsList:
				return ActivityStateInitialized
			}
		}
	}
	return ActivityStateUnobserved
}

// ProjectConnectionLifecycle derives the user-facing summary lifecycle from
// the two independent dimensions (OCL-CLOSE-003). Kept for backward
// compatibility with the Control Center UI; new code should surface
// AuthzState* and ActivityState* separately. With nil client/grant evidence
// the authorization dimension is Unverified, never silently Authorized
// (OCL-R29-009).
func ProjectConnectionLifecycle(enr Enrollment, obs []HostObservation, now time.Time) string {
	authzState := ProjectAuthorizationState(enr, now, nil, nil, nil)
	if authzState == AuthzStateAuthorized && enr.State == EnrollmentStateRedeemed {
		// Redeemed without live client/grant evidence: the CLI's historical
		// nil-projection behavior. Missing evidence is unverified.
		authzState = AuthzStateUnverified
	}
	if authzState != AuthzStateAuthorized {
		return authzState
	}
	switch ProjectActivityState(enr, obs, now) {
	case ActivityStateOperational:
		return "Operational"
	case ActivityStateInitialized:
		return "Connected"
	case ActivityStateOffline:
		return AuthzStateReauthorizationRequired
	default:
		return AuthzStateAuthorized
	}
}
