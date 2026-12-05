// Public ingress: exact-Host routing, visitor authorization, HTTP proxying,
// and WebSocket forwarding (relay side).
package relay

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/access"
	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/metrics"
	"github.com/B-A-M-N/ocliv/internal/protocol"
	"github.com/B-A-M-N/ocliv/internal/proxy"
	"github.com/B-A-M-N/ocliv/internal/transport"
)

// admittedRequestContext is the immutable handoff from verified public
// admission (relay_public.go) to forwarding execution (relay_public_forward.go)
// (ARCH-003). Once constructed, forwarding never re-interprets visitor auth.
type admittedRequestContext struct {
	Target    *routeTarget
	Session   *Session
	IsPublic  bool
	ViaCookie bool
	Managed   *ManagedPrincipal
}

// serveProxied forwards one authorized request over a fresh yamux stream.
// Admission control (budget) runs before stream creation (G02); every stream
// is bound to one request, one lease, one generation (E02).
func (s *Server) serveProxied(w http.ResponseWriter, r *http.Request, t *routeTarget, sess *Session, isPublic, viaCookie bool, managed ...*ManagedPrincipal) {
	var mp *ManagedPrincipal
	if len(managed) > 0 {
		mp = managed[0]
	}
	s.forwardAdmittedRequest(w, r, admittedRequestContext{
		Target:    t,
		Session:   sess,
		IsPublic:  isPublic,
		ViaCookie: viaCookie,
		Managed:   mp,
	})
}

// forwardAdmittedRequest executes forwarding over a yamux stream using an
// immutable admittedRequestContext established by verified admission (ARCH-003).
func (s *Server) forwardAdmittedRequest(w http.ResponseWriter, r *http.Request, admitted admittedRequestContext) {
	t := admitted.Target
	sess := admitted.Session
	isPublic := admitted.IsPublic
	viaCookie := admitted.ViaCookie
	var managed []*ManagedPrincipal
	if admitted.Managed != nil {
		managed = []*ManagedPrincipal{admitted.Managed}
	}
	// MCP-profile admission (P1-10): these requests bypass Ocliv visitor
	// authentication, so a dedicated per-(source,lease) rate budget runs
	// before any stream or budget-slot allocation. Uses the trusted-edge
	// client identity (clientIP), never visitor-supplied identity; no
	// application OAuth token is parsed here. Upstream authorization
	// outcomes are opaque bytes to the relay and therefore not observable
	// — only admission rejections are counted, separately from stream
	// capacity (CapacityRejects) and credential failures.
	if IsMCPMode(t.AccessMode) && !s.mcpAdmission.Allow("mcp:"+clientIP(r)+":"+t.LeaseID) {
		metrics.Global.MCPAdmissionRejects.Add(1)
		s.db.Audit("visitor", "", t.LeaseID, "admission", "denied", "mcp ingress rate limit")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	if err := proxy.CheckRequestSyntax(r); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := proxy.CheckUpgradeSyntax(r); err != nil {
		http.Error(w, "unsupported upgrade", http.StatusBadRequest)
		return
	}
	isWS := proxy.IsWebSocketUpgrade(r)
	if isWS {
		// MCP profiles authenticate upstream, never at the relay: the
		// Ocliv visitor header must not be demanded here (P0-B).
		if !viaCookie && !isPublic && !IsMCPMode(t.AccessMode) && access.ExtractHeader(r) == "" {
			http.Error(w, "visitor authorization required", http.StatusUnauthorized)
			return
		}
		if err := access.CheckUpgradeOrigin(r, tunnelOrigin(r), !viaCookie); err != nil {
			metrics.Global.VisitorAuthFails.Add(1)
			http.Error(w, "websocket origin rejected", http.StatusForbidden)
			return
		}
	}
	if err := sess.Budget.TryAcquire(isWS); err != nil {
		metrics.Global.CapacityRejects.Add(1)
		s.db.Audit("visitor", "", t.LeaseID, "admission", "denied", "budget exceeded")
		http.Error(w, "capacity exceeded", http.StatusServiceUnavailable)
		return
	}
	defer sess.Budget.Release(isWS)
	if isWS {
		if !s.globalBudget.AdmitWS() {
			metrics.Global.CapacityRejects.Add(1)
			s.db.Audit("visitor", "", t.LeaseID, "admission", "denied", "global websocket capacity exceeded")
			http.Error(w, "relay at capacity", http.StatusServiceUnavailable)
			return
		}
		defer s.globalBudget.ReleaseWS()
	} else {
		if !s.globalBudget.AdmitHTTP() {
			metrics.Global.CapacityRejects.Add(1)
			s.db.Audit("visitor", "", t.LeaseID, "admission", "denied", "global http capacity exceeded")
			http.Error(w, "relay at capacity", http.StatusServiceUnavailable)
			return
		}
		defer s.globalBudget.ReleaseHTTP()
	}

	if sess.Yamux.IsClosed() {
		http.Error(w, "agent offline", http.StatusServiceUnavailable)
		return
	}
	conn, err := transport.OpenStream(sess.Yamux)
	if err != nil {
		metrics.Global.CapacityRejects.Add(1)
		http.Error(w, "capacity exceeded", http.StatusServiceUnavailable)
		return
	}
	stream := asExchangeStream(conn)
	defer stream.Close()
	stopVisitor := context.AfterFunc(r.Context(), stream.interrupt)
	defer stopVisitor()

	// Re-check identity at dispatch (P1-5): the live session must still
	// be the admitted one — same object, same generation. A reconnect
	// or replacement racing admission must not route this request's
	// stream to a different agent generation (F13).
	if cur, live := s.liveSession(t.LeaseID); !live || !admittedSessionCurrent(cur, sess, t.Generation) {
		http.Error(w, "agent offline", http.StatusServiceUnavailable)
		return
	}
	// Test-only barrier (P2-1): a test may replace the live session
	// here to land exactly in the check-to-write window. The head
	// below still binds the admitted generation, so the agent-side
	// gate rejects the stale write; nothing here trusts the new
	// session for this request.
	if s.dispatchHold != nil {
		s.dispatchHold()
	}

	reqID := newRequestID()
	if observer, ok := w.(interface{ setExchangeIdentity(string, uint64) }); ok {
		observer.setExchangeIdentity(reqID, sess.Generation)
	}
	// Single canonical visitor header sanitation pipeline (OCL-R13-007):
	// sanitize into ordered HeaderFields once, append trusted relay metadata,
	// and derive legacy map[string]string from the exact same field slice.
	// Emit RawPath / HeaderFields on the wire only when negotiated with the
	// attached publisher (OCL-R13-004).
	canonicalFields := proxy.SanitizeVisitorHeaderFields(r.Header)
	if cookies := proxy.AppCookies(r); cookies != "" {
		canonicalFields = append(canonicalFields, protocol.HeaderField{Name: "Cookie", Value: cookies})
	}
	canonicalFields = append(canonicalFields,
		protocol.HeaderField{Name: "X-Forwarded-Host", Value: strings.ToLower(r.Host)},
		protocol.HeaderField{Name: "X-Forwarded-Proto", Value: publicScheme(r)},
	)
	head := protocol.RequestHead{
		Type: "request_head", Proto: protocol.Version, RequestID: reqID,
		LeaseID: t.LeaseID, Generation: sess.Generation,
		Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery,
		RemoteIP: clientIP(r), PubOrigin: tunnelOrigin(r),
		BodyKnown: r.ContentLength >= 0, BodyLen: r.ContentLength,
		UpgradeWS: isWS,
	}
	if sess.HasCapability(protocol.CapabilityEscapedPathV1) {
		head.RawPath = r.URL.EscapedPath()
	}
	// Managed OAuth: the relay owns the upstream identity and effective scopes.
	// Typed RequestHead fields are authoritative for modern publishers; the
	// relay-minted headers remain populated AFTER SanitizeVisitorHeaderFields for
	// rolling compatibility with older upstreams/agents.
	var mp *ManagedPrincipal
	var pubPolicyRev uint64
	if len(managed) > 0 && managed[0] != nil && managed[0].Subject != "" {
		mp = managed[0]
		effectiveScopes := mapManagedOAuthScopesToIngress(mp.Scopes)
		if s.authz != nil {
			pubPol, pErr := s.authz.Store().GetPublicationPolicy(t.TenantID, t.RouteID)
			if pErr != nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			pubPolicyRev = pubPol.Revision
			if !pubPol.AllowsManagementWrite() {
				effectiveScopes = []string{"ocliv:read"}
			}
		} else {
			effectiveScopes = []string{"ocliv:read"}
		}
		head.VerifiedSubject = mp.Subject
		head.VerifiedRoute = t.RouteID
		head.VerifiedScopes = effectiveScopes
		canonicalFields = append(canonicalFields,
			protocol.HeaderField{Name: "X-Ocliv-Upstream-Sub", Value: mp.Subject},
			protocol.HeaderField{Name: "X-Ocliv-Route", Value: t.RouteID},
		)
	}
	head.Headers = proxy.FlattenHeaderFields(canonicalFields, false)
	if sess.HasCapability(protocol.CapabilityMultiValueHeadersV1) {
		head.HeaderFields = canonicalFields
	}
	sendReqTrailers := sess.HasCapability(protocol.CapabilityRequestTrailersV1)
	if sendReqTrailers {
		head.DeclaredTrailers = proxy.DeclaredRequestTrailerNames(r.Header, r.Trailer)
	}
	// Bind managed-OAuth streams to a revocation- and expiry-aware lifecycle
	// context BEFORE writing the request head so client/token revocation or
	// token expiry immediately terminates active SSE/HTTP/WebSocket streams
	// (SEC-005 / OCL-AUD-001).
	req := r
	if mp != nil {
		var (
			streamCtx    context.Context
			cancelStream context.CancelFunc
		)
		if !mp.ExpiresAt.IsZero() {
			streamCtx, cancelStream = context.WithDeadline(r.Context(), mp.ExpiresAt)
		} else {
			streamCtx, cancelStream = context.WithCancel(r.Context())
		}
		defer cancelStream()
		// Closing the yamux stream on context cancellation immediately unblocks
		// in-flight SSE/WebSocket reads and notifies the publisher.
		stopClose := context.AfterFunc(streamCtx, stream.interrupt)
		defer stopClose()
		tokenScope := strings.Join(mp.Scopes, " ")
		if s.streamRegisterHold != nil {
			s.streamRegisterHold()
		}
		s.streams.register(reqID, activeManagedStream{
			tenantID:       t.TenantID,
			routeID:        t.RouteID,
			clientID:       mp.Subject,
			tokenID:        mp.TokenID,
			tokenScope:     tokenScope,
			policyRevision: pubPolicyRev,
			leaseID:        t.LeaseID,
			credentialKind: mp.CredentialKind,
			credentialID:   mp.CredentialID,
			cancel:         cancelStream,
			closeConn:      stream.interrupt,
		})
		defer s.streams.unregister(reqID)
		// Post-register revocation recheck closes the dispatch-vs-revocation race
		// window using the FULL live authorization predicate (grant, grant scopes,
		// durable publication policy, trust/visitor policy, publication enabled
		// state, client registration, and token revocation, OCL-RR-004, OCL-R13-008).
		// For agent credentials the recheck validates the agent credential
		// itself, so a key revoked between admission and registration denies
		// the request before anything reaches the upstream (OCL-AGENT-005).
		if s.authz != nil {
			if mp.CredentialKind == authz.CredentialAgent && mp.CredentialID != "" {
				// OCL-R28-004: the complete credential-aware authority
				// predicate — credential record AND client, grant,
				// provenance, effective scope, and live publication scope
				// policy — revalidated after stream registration so a
				// client/grant revocation that raced admission still denies
				// the request before anything reaches the upstream.
				principal := authz.VerifiedPrincipal{
					Kind:         mp.CredentialKind,
					Subject:      mp.Subject,
					CredentialID: mp.CredentialID,
					TenantID:     t.TenantID,
					RouteID:      t.RouteID,
					Scopes:       mp.Scopes,
					ExpiresAt:    mp.ExpiresAt,
				}
				if err := authz.ValidateVerifiedPrincipalLive(s.authz.Store(), principal, time.Now().UTC()); err != nil {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
			} else if mp.TokenID != "" && mp.CredentialKind != authz.CredentialAgent {
				if err := authz.ValidateLivePrincipalWithScopes(s.authz.Store(), mp.Subject, t.TenantID, t.RouteID, mp.TokenID, tokenScope); err != nil {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
			}
			if !s.isPublicationLiveForStream(t.TenantID, t.RouteID) {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
		}
		req = r.WithContext(streamCtx)
	}
	if !stream.admit(req.Context()) {
		http.Error(w, "exchange cancelled", http.StatusUnauthorized)
		return
	}
	rawHead, err := protocol.MarshalJSON(head)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := protocol.WriteFrame(stream, protocol.FRequestHead, rawHead); err != nil {
		http.Error(w, "agent unreachable", http.StatusBadGateway)
		return
	}
	if isWS {
		s.serveWebSocket(w, req, stream, reqID, t, sess)
		return
	}
	s.serveHTTP(w, req, stream, t, r.Context(), sendReqTrailers)
}
