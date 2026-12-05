package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/agent"
	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/protocol"
	"github.com/B-A-M-N/ocliv/internal/store"
)

// Exercises real signed management requests and OAuth enrollment flows for
// two independent connections. Stream cancellation is observed at the
// relay's registered cancellation boundary.
func TestR31IndependentConnectionsReplacement(t *testing.T) {
	f := newAgentCredMgmtFixture(t)
	post := func(suffix string, body string) *httptest.ResponseRecorder {
		t.Helper()
		path := fmt.Sprintf("/v1/agent/mcp-routes/%s/authz/enrollments%s", f.routeID, suffix)
		now := time.Now().UTC()
		var n [16]byte
		if _, err := rand.Read(n[:]); err != nil {
			t.Fatal(err)
		}
		nonce := base64.StdEncoding.EncodeToString(n[:])
		digest := agent.MgmtBodySHA256([]byte(body))
		sig := ed25519.Sign(f.priv, agent.MgmtMessageV2(f.keyID, http.MethodPost, path, now, nonce, digest))
		r := httptest.NewRequest(http.MethodPost, "https://mgmt.example.org"+path, strings.NewReader(body))
		r.Header.Set("X-Ocliv-Key", f.keyID)
		r.Header.Set("X-Ocliv-TS", now.Format(time.RFC3339Nano))
		r.Header.Set("X-Ocliv-Nonce", nonce)
		r.Header.Set("X-Ocliv-Sig", base64.StdEncoding.EncodeToString(sig))
		r.Header.Set("X-Ocliv-Sig-Version", "2")
		r.Header.Set("X-Ocliv-Body-SHA256", digest)
		w := httptest.NewRecorder()
		f.s.handleAgentPublications(w, r)
		return w
	}
	type connection struct {
		id, client, token, cap string
		server                 *authz.Server
	}
	redeem := func(w *httptest.ResponseRecorder) connection {
		t.Helper()
		if w.Code != http.StatusCreated {
			t.Fatalf("issue: %d %s", w.Code, w.Body.String())
		}
		var issue struct {
			ID  string `json:"enrollment_id"`
			URL string `json:"enrollment_url"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &issue); err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(issue.URL, "/e/")
		if len(parts) != 2 {
			t.Fatalf("bad enrollment URL %q", issue.URL)
		}
		raw := parts[1]
		issuer, err := f.st.LoadIssuer()
		if err != nil {
			t.Fatal(err)
		}
		identity := authz.ResolveConnectionIdentity(nil, parts[0], "https://mgmt.example.org/r/"+f.routeID+"/oauth", raw)
		srv := authz.NewServer(issuer, f.st, f.tenant, f.routeID, identity.ResourceURL, identity.IssuerURL)
		srv.EnrollmentCap = raw
		reg := httptest.NewRecorder()
		srv.ServeEnrollmentRegister(reg, httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(`{"client_name":"test","redirect_uris":["https://chatgpt.com/connector_platform_oauth_redirect"],"token_endpoint_auth_method":"none"}`)), raw)
		if reg.Code != http.StatusCreated {
			t.Fatalf("register: %d %s", reg.Code, reg.Body.String())
		}
		var client struct {
			ID string `json:"client_id"`
		}
		if err := json.Unmarshal(reg.Body.Bytes(), &client); err != nil {
			t.Fatal(err)
		}
		verifier := "r31-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
		sum := sha256.Sum256([]byte(verifier))
		q := url.Values{"client_id": {client.ID}, "redirect_uri": {"https://chatgpt.com/connector_platform_oauth_redirect"}, "response_type": {"code"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "state": {"r31"}, "resource": {srv.RouteURL}}
		ar := httptest.NewRecorder()
		srv.ServeEnrollmentAuthorize(ar, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil), raw)
		if ar.Code != http.StatusFound {
			t.Fatalf("authorize: %d %s", ar.Code, ar.Body.String())
		}
		loc, err := url.Parse(ar.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		form := url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {"https://chatgpt.com/connector_platform_oauth_redirect"}, "client_id": {client.ID}, "code_verifier": {verifier}, "resource": {srv.RouteURL}}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		token := httptest.NewRecorder()
		srv.ServeToken(token, req)
		if token.Code != http.StatusOK {
			t.Fatalf("token: %d %s", token.Code, token.Body.String())
		}
		var tr struct {
			Access string `json:"access_token"`
		}
		if err := json.Unmarshal(token.Body.Bytes(), &tr); err != nil || tr.Access == "" {
			t.Fatalf("token response: %v", err)
		}
		return connection{id: issue.ID, client: client.ID, token: tr.Access, cap: raw, server: srv}
	}
	a := redeem(post("", `{"label":"A"}`))
	b := redeem(post("", `{"label":"B"}`))
	issuer, err := f.st.LoadIssuer()
	if err != nil {
		t.Fatal(err)
	}
	authorizer := authz.NewAuthorizer(issuer, f.st)
	allowed := func(c connection) bool {
		r := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(nil))
		r.Header.Set("Authorization", "Bearer "+c.token)
		_, err := authorizer.AuthorizeClaims(r, c.server.RouteURL, c.server.IssuerURL, f.tenant, f.routeID)
		return err == nil
	}
	if !allowed(a) || !allowed(b) {
		t.Fatal("initial authorities not usable")
	}
	startStream := func(c connection) (<-chan struct{}, func()) {
		t.Helper()
		relayEnd, upstreamEnd := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		id := "r31-" + c.client
		f.s.streams.register(id, activeManagedStream{tenantID: f.tenant, routeID: f.routeID, clientID: c.client, cancel: cancel, closeConn: func() { _ = relayEnd.Close() }})
		req := httptest.NewRequest(http.MethodGet, c.server.RouteURL, nil).WithContext(ctx)
		x := newHTTPExchange(f.s, httptest.NewRecorder(), req, relayEnd, &routeTarget{LeaseID: "lse-contract", TenantID: f.tenant, RouteID: f.routeID, ExpiresAt: time.Now().Add(time.Hour)})
		x.headTimeout = 2 * time.Second
		done, ready := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			defer f.s.streams.unregister(id)
			defer func() {
				if r := recover(); r != nil && r != http.ErrAbortHandler {
					panic(r)
				}
			}()
			x.run()
		}()
		go func() {
			_, _, _ = protocol.ReadFrame(upstreamEnd)
			head, _ := protocol.MarshalJSON(protocol.ResponseHead{Type: "response_head", Proto: protocol.Version, Status: http.StatusOK, Headers: map[string]string{"Content-Type": "text/event-stream"}})
			_ = protocol.WriteFrame(upstreamEnd, protocol.FResponseHead, head)
			_ = protocol.WriteFrame(upstreamEnd, protocol.FResponseData, []byte("data: ready\n\n"))
			close(ready)
			_, _, _ = protocol.ReadFrame(upstreamEnd)
		}()
		select {
		case <-ready:
		case <-time.After(2 * time.Second):
			t.Fatal("SSE stream did not initialize")
		}
		return done, func() { cancel(); _ = relayEnd.Close(); _ = upstreamEnd.Close() }
	}
	doneA, cleanupA := startStream(a)
	defer cleanupA()
	doneB, cleanupB := startStream(b)
	defer cleanupB()
	bad := post("/"+a.id+"/reauthorize", `{"ttl_seconds":59}`)
	if bad.Code != http.StatusBadRequest || !allowed(a) || !allowed(b) {
		t.Fatalf("failed replacement changed authority: %d", bad.Code)
	}
	select {
	case <-doneA:
		t.Fatal("failed replacement terminated A")
	default:
	}
	replacement := redeem(post("/"+a.id+"/reauthorize", `{}`))
	if allowed(a) || !allowed(b) || !allowed(replacement) {
		t.Fatal("replacement changed incorrect authority")
	}
	select {
	case <-doneA:
	case <-time.After(2 * time.Second):
		t.Fatal("A stream not terminated")
	}
	select {
	case <-doneB:
		t.Fatal("B stream terminated")
	default:
	}
	// Reopen the database and reconstruct authority state, as after restart.
	if err := f.db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(f.dbPath())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := f.rebindDB(db); err != nil {
		t.Fatal(err)
	}
	issuer, err = f.st.LoadIssuer()
	if err != nil {
		t.Fatal(err)
	}
	authorizer = authz.NewAuthorizer(issuer, f.st)
	if allowed(a) || !allowed(b) || !allowed(replacement) {
		t.Fatal("replacement authority did not survive database reopen")
	}

}
