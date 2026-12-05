package relay

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
)

// activeManagedStream tracks an already-admitted proxied stream (HTTP/SSE or
// WebSocket) bound to a managed OAuth authorization identity so client, token,
// or route revocation immediately terminates active streams without disturbing
// unrelated clients (SEC-005 / OCL-AUD-001).
type activeManagedStream struct {
	tenantID       string
	routeID        string
	clientID       string
	tokenID        string
	tokenScope     string
	policyRevision uint64
	leaseID        string
	// CredentialKind + credentialID support agent API key streams
	// (OCL-AGENT-005): a credential-aware live-principal validator rechecks
	// the agent credential itself after registration, so revocation
	// terminates streams authenticated by that key.
	credentialKind authz.CredentialKind
	credentialID   string
	cancel         context.CancelFunc
	closeConn      func()
}

type streamRegistry struct {
	mu      sync.Mutex
	streams map[string]activeManagedStream
}

func newStreamRegistry() streamRegistry {
	return streamRegistry{streams: map[string]activeManagedStream{}}
}

func (r *streamRegistry) register(id string, st activeManagedStream) {
	if id == "" {
		return
	}
	r.mu.Lock()
	r.streams[id] = st
	r.mu.Unlock()
}

func (r *streamRegistry) unregister(id string) {
	if id == "" {
		return
	}
	r.mu.Lock()
	delete(r.streams, id)
	r.mu.Unlock()
}

func (r *streamRegistry) cancelMatching(match func(activeManagedStream) bool) int {
	var toCancel []activeManagedStream
	r.mu.Lock()
	for id, st := range r.streams {
		if match(st) {
			toCancel = append(toCancel, st)
			delete(r.streams, id)
		}
	}
	r.mu.Unlock()
	for _, st := range toCancel {
		if st.cancel != nil {
			st.cancel()
		}
		if st.closeConn != nil {
			st.closeConn()
		}
	}
	return len(toCancel)
}

func (r *streamRegistry) cancelClient(tenantID, routeID, clientID string) int {
	return r.cancelMatching(func(st activeManagedStream) bool {
		return st.tenantID == tenantID && st.routeID == routeID && st.clientID == clientID
	})
}

func (r *streamRegistry) cancelToken(tenantID, routeID, tokenID string) int {
	if tokenID == "" {
		return 0
	}
	return r.cancelMatching(func(st activeManagedStream) bool {
		return st.tenantID == tenantID && st.routeID == routeID && st.tokenID == tokenID
	})
}

func (r *streamRegistry) cancelRoute(tenantID, routeID string) int {
	return r.cancelMatching(func(st activeManagedStream) bool {
		return st.tenantID == tenantID && st.routeID == routeID
	})
}

// cancelInvalidated cancels ONLY those active streams on (tenantID, routeID)
// whose live authorization no longer passes stillValid, leaving unrelated
// independently authorized clients connected (OCL-R3-003).
func (r *streamRegistry) cancelInvalidated(tenantID, routeID string, stillValid func(activeManagedStream) bool) int {
	// Snapshot matching candidates under lock, evaluate stillValid outside lock
	// (which may query SQLite), then remove and cancel invalidated entries.
	type entry struct {
		id string
		st activeManagedStream
	}
	var candidates []entry
	r.mu.Lock()
	for id, st := range r.streams {
		if st.tenantID == tenantID && st.routeID == routeID {
			candidates = append(candidates, entry{id: id, st: st})
		}
	}
	r.mu.Unlock()

	var toCancel []activeManagedStream
	for _, c := range candidates {
		if !stillValid(c.st) {
			r.mu.Lock()
			if cur, ok := r.streams[c.id]; ok {
				delete(r.streams, c.id)
				toCancel = append(toCancel, cur)
			}
			r.mu.Unlock()
		}
	}
	for _, st := range toCancel {
		if st.cancel != nil {
			st.cancel()
		}
		if st.closeConn != nil {
			st.closeConn()
		}
	}
	return len(toCancel)
}

// AuthorityInvalidationKind names the committed authority mutation that must
// immediately terminate affected active streams (SEC-003 / SEC-004 / ARCH-003).
type AuthorityInvalidationKind string

const (
	AuthorityInvalidationToken      AuthorityInvalidationKind = "token"
	AuthorityInvalidationClient     AuthorityInvalidationKind = "client"
	AuthorityInvalidationRoute      AuthorityInvalidationKind = "route"
	AuthorityInvalidationPolicyEval AuthorityInvalidationKind = "policy_reeval"
	// AuthorityInvalidationCredential terminates streams authenticated by
	// one agent API credential (rotation or revocation) without touching
	// unrelated agents on the same route (OCL-AGENT-005).
	AuthorityInvalidationCredential AuthorityInvalidationKind = "credential"
)

// AuthorityInvalidationTarget identifies the scope of a committed authority
// revocation or policy tightening.
type AuthorityInvalidationTarget struct {
	Kind     AuthorityInvalidationKind
	TenantID string
	RouteID  string
	ClientID string
	TokenID  string
	// CredentialID scopes AuthorityInvalidationCredential to one agent key.
	CredentialID string
}

// cancelCredential terminates streams authenticated by one exact agent
// credential on (tenantID, routeID), leaving unrelated agents connected
// (OCL-AGENT-005).
func (r *streamRegistry) cancelCredential(tenantID, routeID, credentialID string) int {
	if credentialID == "" {
		return 0
	}
	return r.cancelMatching(func(st activeManagedStream) bool {
		return st.tenantID == tenantID && st.routeID == routeID &&
			st.credentialKind == authz.CredentialAgent && st.credentialID == credentialID
	})
}

// invalidateCommittedAuthority is the single canonical entrypoint for
// terminating active managed streams after any committed authority revocation,
// policy tightening, publication disable, or publication deletion.
func (s *Server) invalidateCommittedAuthority(target AuthorityInvalidationTarget) int {
	if s == nil {
		return 0
	}
	switch target.Kind {
	case AuthorityInvalidationToken:
		return s.streams.cancelToken(target.TenantID, target.RouteID, target.TokenID)
	case AuthorityInvalidationClient:
		return s.streams.cancelClient(target.TenantID, target.RouteID, target.ClientID)
	case AuthorityInvalidationRoute:
		return s.streams.cancelRoute(target.TenantID, target.RouteID)
	case AuthorityInvalidationCredential:
		return s.streams.cancelCredential(target.TenantID, target.RouteID, target.CredentialID)
	case AuthorityInvalidationPolicyEval:
		if s.authz == nil {
			return s.streams.cancelRoute(target.TenantID, target.RouteID)
		}
		return s.streams.cancelInvalidated(target.TenantID, target.RouteID, func(st activeManagedStream) bool {
			// Credential-aware live predicate (OCL-AGENT-005, OCL-R28-004):
			// the single shared ValidateVerifiedPrincipalLive contract —
			// agent streams revalidate the credential AND the complete
			// underlying authority; OAuth streams keep the token-JTI
			// revocation check. Streams registered before the credential
			// kinds existed carry an empty kind: legacy OAuth.
			kind := st.credentialKind
			if kind == "" {
				kind = authz.CredentialOAuth
			}
			principal := authz.VerifiedPrincipal{
				Kind:         kind,
				Subject:      st.clientID,
				CredentialID: st.credentialID,
				TenantID:     st.tenantID,
				RouteID:      st.routeID,
				Scopes:       strings.Fields(st.tokenScope),
			}
			return authz.ValidateVerifiedPrincipalLive(s.authz.Store(), principal, time.Now().UTC()) == nil
		})
	default:
		return 0
	}
}
