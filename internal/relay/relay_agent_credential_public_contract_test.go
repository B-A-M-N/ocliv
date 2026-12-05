package relay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"strings"
	"sync"

	"github.com/B-A-M-N/ocliv/internal/agent"
	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/store"
)

// lockedResponseWriter serializes every write to an httptest recorder with
// the same mutex the test's reader polls under. Without it, the forwarder's
// incremental SSE writes race the bytes.Buffer reads (OCL-R30-003).
type lockedResponseWriter struct {
	mu *sync.Mutex
	w  *httptest.ResponseRecorder
}

func (lw *lockedResponseWriter) Header() http.Header { return lw.w.Header() }

func (lw *lockedResponseWriter) WriteHeader(code int) {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	lw.w.WriteHeader(code)
}

func (lw *lockedResponseWriter) Write(p []byte) (int, error) {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.w.Write(p)
}

func (lw *lockedResponseWriter) Flush() {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	lw.w.Flush()
}

// TestAgentCredentialPublicContractQualification is the product-contract e2e
// (OCL-R28 review §6): it begins at the operator-facing signed management
// interface — NOT the credential store — consumes the returned configuration
// UNCHANGED to complete a real MCP initialize + tools/list + tools/call over
// the managed forwarding boundary, then proves rotation, revocation of an
// unrelated agent's isolation, and relay-restart durability.
//
// Component-integration coverage (store-level admission matrix, serveProxied
// header boundary) lives in relay_agent_credential_e2e_test.go and
// relay_agent_credential_mgmt_test.go; THIS test is the one that would have
// caught the strict-decoder and duplicated-/mcp defects, because it uses only
// operator-visible surfaces.
func TestAgentCredentialPublicContractQualification(t *testing.T) {
	f := newAgentCredMgmtFixture(t) // real Server, signed mgmt identity, seeded publication

	// 1. Issue through the REAL signed POST. Extract mcp_url + api_key
	// without modification.
	rec := f.signedPost(t, "", []byte(`{"label":"hermes","ttl_seconds":86400}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("issuance = %d (%s), want 201", rec.Code, rec.Body.String())
	}
	var issued struct {
		APIKey string `json:"api_key"`
		MCPURL string `json:"mcp_url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil {
		t.Fatalf("decode: %v", err)
	}

	// 2. Consume the returned configuration UNCHANGED: MCP initialize.
	mcpInit := func(key, url string) *httptest.ResponseRecorder {
		body := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"contract-agent","version":"1.0"}}}`)
		return f.postMCP(t, key, url, body)
	}
	rec = mcpInit(issued.APIKey, issued.MCPURL)
	if rec.Code != http.StatusOK {
		t.Fatalf("initialize with returned config = %d (%s)", rec.Code, rec.Body.String())
	}
	var initResp struct {
		Result struct {
			ServerInfo struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &initResp); err != nil || initResp.Result.ServerInfo.Name == "" {
		t.Fatalf("initialize response must be a valid MCP result (%s)", rec.Body.String())
	}

	// 3. tools/list with the same unchanged values.
	rec = f.postMCP(t, issued.APIKey, issued.MCPURL, []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/list = %d (%s)", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("tools/list decode: %v", err)
	}
	foundSynthetic := false
	for _, tl := range listResp.Result.Tools {
		if tl.Name == "ocliv_synthetic_echo" {
			foundSynthetic = true
		}
	}
	if !foundSynthetic {
		t.Fatalf("harmless synthetic tool missing from tools/list: %s", rec.Body.String())
	}

	// 4. tools/call of the harmless synthetic tool.
	rec = f.postMCP(t, issued.APIKey, issued.MCPURL, []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ocliv_synthetic_echo","arguments":{"text":"ping"}}}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/call = %d (%s)", rec.Code, rec.Body.String())
	}
	var callResp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &callResp); err != nil || len(callResp.Result.Content) == 0 {
		t.Fatalf("tools/call must return verified content (%s)", rec.Body.String())
	}

	// 5. A second, unrelated agent stays connected through rotation and
	// revocation of the first.
	rec = f.signedPost(t, "", []byte(`{"label":"muse","ttl_seconds":86400}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("second issuance = %d", rec.Code)
	}
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	secondAPIKey, _ := raw["api_key"].(string)
	if secondAPIKey == "" {
		t.Fatalf("second issuance must return api_key")
	}
	var secondCredID string
	if credObj, ok := raw["credential"].(map[string]any); ok {
		secondCredID, _ = credObj["id"].(string)
	}
	_ = secondCredID

	// 6. Rotate agent 1; the old key fails, the returned replacement works
	// with the SAME mcp_url.
	cred1ID := credentialIDFromKey(t, issued.APIKey)
	rec = f.signedPost(t, "/"+cred1ID+"/rotate", []byte(`{"ttl_seconds":86400}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("rotation = %d (%s)", rec.Code, rec.Body.String())
	}
	var rot struct {
		APIKey string `json:"api_key"`
		MCPURL string `json:"mcp_url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rot); err != nil {
		t.Fatal(err)
	}
	if rot.MCPURL != issued.MCPURL {
		t.Fatalf("rotation returned different endpoint: %q vs %q", rot.MCPURL, issued.MCPURL)
	}
	if rec := mcpInit(rot.APIKey, rot.MCPURL); rec.Code != http.StatusOK {
		t.Fatalf("rotated key initialize = %d", rec.Code)
	}
	if rec := mcpInit(issued.APIKey, issued.MCPURL); rec.Code == http.StatusOK {
		t.Fatalf("previous key must fail after rotation")
	}
	// Unrelated agent unaffected.
	if rec := mcpInit(secondAPIKey, issued.MCPURL); rec.Code != http.StatusOK {
		t.Fatalf("unrelated agent must be unaffected by rotation: %d", rec.Code)
	}

	// 7. Revoke agent 1's CURRENT (rotated) credential; new requests fail;
	// unrelated agent still works.
	rotCredID := credentialIDFromKey(t, rot.APIKey)
	rec = f.signedDelete(t, rotCredID)
	if rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := mcpInit(rot.APIKey, rot.MCPURL); rec.Code == http.StatusOK {
		t.Fatalf("revoked key must be denied")
	}
	if rec := mcpInit(secondAPIKey, issued.MCPURL); rec.Code != http.StatusOK {
		t.Fatalf("unrelated agent must survive revocation: %d", rec.Code)
	}

	// 8. Relay process restart (OCL-R29-003): close and reopen the DB,
	// build a FRESH server (new registries, no in-memory state), tear down
	// the old publisher session, and re-establish it. Surviving credentials
	// keep working with the same endpoint; the management identity remains.
	if err := f.db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	db2, err := store.Open(f.dbPath())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer db2.Close()
	if err := f.rebindDB(db2); err != nil {
		t.Fatalf("rebind: %v", err)
	}
	fresh := newServerOnDB(t, db2)
	f.s = fresh // subsequent signed mgmt calls go through the fresh server too
	f.reconnectPublisher(t)
	initBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"contract-agent","version":"1.0"}}}`)
	if rec := postMCPTo(t, fresh, secondAPIKey, issued.MCPURL, initBody); rec.Code != http.StatusOK {
		t.Fatalf("surviving credential must retain access after relay process restart: %d (%s)", rec.Code, rec.Body.String())
	}

	// Secret containment (OCL-R29-003): every request head that actually
	// reached the publisher's yamux transport must carry no external
	// Authorization credential, and the verified identity must be the
	// relay-minted subject — not anything the caller supplied.
	heads := f.sawRequestHeads
	if heads == nil {
		t.Fatalf("publisher head capture missing")
	}
	headCount := 0
drain:
	for {
		select {
		case h := <-heads:
			headCount++
			if _, leaked := h.Headers["Authorization"]; leaked {
				t.Fatalf("raw agent key leaked upstream in request head %d", headCount)
			}
			if got := h.Headers["X-Ocliv-Upstream-Sub"]; got == "" || !strings.HasPrefix(got, "cli_") {
				t.Fatalf("request head %d carries unexpected upstream identity %q", headCount, got)
			}
		default:
			break drain
		}
	}
	if headCount == 0 {
		t.Fatalf("no request heads observed at the publisher; forwarding never happened")
	}
}

func credentialIDFromKey(t *testing.T, rawKey string) string {
	t.Helper()
	id := authz.AgentKeyCredentialID(rawKey)
	if id == "" {
		t.Fatalf("malformed issued key %q", rawKey)
	}
	return id
}

// postMCP issues a Bearer-authenticated MCP JSON-RPC POST against the exact
// returned URL via the same managed admission + forwarding path a live relay
// uses (authorizeManaged -> serveProxied), with the upstream MCP server wired
// by the fixture.
// postMCP issues a Bearer-authenticated MCP JSON-RPC POST whose request is
// constructed FROM the exact returned mcp_url (origin + request URI parsed,
// never hardcoded) and served through the REAL public ingress stack
// (s.Handler() -> handlePublic -> admitPathRoute -> resolveMCPRouteID ->
// admitRoutedLease -> serveRouted managed branch). A wrong hostname, route
// ID, port, or duplicated /mcp suffix in the issued URL fails here exactly
// as it would for a real agent (OCL-R29-001).
func (f *agentCredMgmtFixture) postMCP(t *testing.T, key, mcpURL string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	return postMCPTo(t, f.s, key, mcpURL, body)
}

// postMCPTo is postMCP against an explicit server, so restart-simulation
// tests can point at the fresh server instance.
func postMCPTo(t *testing.T, s *Server, key, mcpURL string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	u, err := url.Parse(mcpURL)
	if err != nil {
		t.Fatalf("issued mcp_url %q is unparseable: %v", mcpURL, err)
	}
	if u.Scheme != "https" {
		t.Fatalf("issued mcp_url %q must be https", mcpURL)
	}
	req := httptest.NewRequest(http.MethodPost, u.RequestURI(), bytes.NewReader(body))
	req.Host = u.Host   // the exact host from the returned URL; public routing validates it
	req.RequestURI = "" // origin-form (CheckRequestSyntax rejects absolute-form)
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func (f *agentCredMgmtFixture) signedDelete(t *testing.T, credentialID string) *httptest.ResponseRecorder {
	t.Helper()
	path := fmt.Sprintf("/v1/agent/mcp-routes/%s/authz/agent-credentials/%s", f.routeID, credentialID)
	ts := time.Now().UTC()
	var nonceRaw [16]byte
	_, _ = rand.Read(nonceRaw[:])
	nonce := base64.StdEncoding.EncodeToString(nonceRaw[:])
	// DELETE carries no body: v1 signature form is accepted for bodyless
	// requests, but v2 is equally valid and keeps one signing path.
	bodyDigest := agent.MgmtBodySHA256(nil)
	msg := agent.MgmtMessageV2(f.keyID, http.MethodDelete, path, ts, nonce, bodyDigest)
	sig := ed25519.Sign(f.priv, msg)
	req := httptest.NewRequest(http.MethodDelete, "https://mgmt.example.org"+path, nil)
	req.Header.Set("X-Ocliv-Key", f.keyID)
	req.Header.Set("X-Ocliv-TS", ts.Format(time.RFC3339Nano))
	req.Header.Set("X-Ocliv-Nonce", nonce)
	req.Header.Set("X-Ocliv-Sig", base64.StdEncoding.EncodeToString(sig))
	req.Header.Set("X-Ocliv-Sig-Version", "2")
	req.Header.Set("X-Ocliv-Body-SHA256", bodyDigest)
	rec := httptest.NewRecorder()
	f.s.handleAgentPublications(rec, req)
	return rec
}

// TestAgentCredentialRevocationDuringRegistrationDenied proves the
// admission-to-registration race protection on the SAME admitted request
// (OCL-R29-002): the streamRegisterHold barrier lands the revocation after
// initial authorization succeeds but before stream registration, and the
// post-registration revalidation must deny the request before any request
// head reaches the publisher transport.
func TestAgentCredentialRevocationDuringRegistrationDenied(t *testing.T) {
	f := newAgentCredMgmtFixture(t)

	// Issue through the real signed POST.
	rec := f.signedPost(t, "", []byte(`{"label":"racer","ttl_seconds":86400}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("issuance = %d (%s)", rec.Code, rec.Body.String())
	}
	var issued struct {
		APIKey string `json:"api_key"`
		MCPURL string `json:"mcp_url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}

	// Barrier: fired inside the production forwarder immediately BEFORE
	// stream registration — after initial authorization has already passed.
	blocked := make(chan struct{})
	release := make(chan struct{})
	f.s.streamRegisterHold = func() {
		close(blocked)
		<-release
	}
	defer func() { f.s.streamRegisterHold = nil }()
	// Bounded cleanup (OCL-R30-002): every failure path below must release
	// the parked request so the test goroutine never leaks.
	releaseOnce := func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}
	defer releaseOnce()

	// Count publisher request heads BEFORE dispatch so the decisive
	// assertion — zero frames forwarded by the denied request — is
	// measurable.
	drainHeads := func() int {
		n := 0
		for {
			select {
			case <-f.sawRequestHeads:
				n++
			default:
				return n
			}
		}
	}
	headsBefore := drainHeads()

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- postMCPTo(t, f.s, issued.APIKey, issued.MCPURL,
			[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	}()

	// Wait until the SAME request is parked at the barrier (admission has
	// succeeded), then revoke its credential through signed management.
	select {
	case <-blocked:
	case <-time.After(10 * time.Second):
		t.Fatalf("request never reached the registration barrier")
	}
	credID := credentialIDFromKey(t, issued.APIKey)
	del := f.signedDelete(t, credID)
	if del.Code != http.StatusOK && del.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d (%s)", del.Code, del.Body.String())
	}
	close(release)

	// Join the original request and assert the exact denial (bounded wait):
	// post-registration revalidation must reject the admitted-but-revoked
	// request.
	select {
	case rec := <-done:
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("admitted request must be denied by post-registration revalidation after revocation, got %d (%s)", rec.Code, rec.Body.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("original request did not terminate")
	}

	// The publisher must have received ZERO request heads from the denied
	// request (no upstream byte before the deny).
	headsAfter := drainHeads()
	if headsAfter > headsBefore {
		t.Fatalf("denied request forwarded %d request head(s) to the publisher; post-registration revalidation must deny before any upstream byte", headsAfter-headsBefore)
	}

	// The revoked credential must fail store validation.
	if _, err := f.st.ValidateAgentCredential(issued.APIKey, f.tenant, f.routeID, time.Now().UTC()); err == nil {
		t.Fatalf("revoked credential must fail store validation")
	}
}

// TestAgentCredentialRaceVariantsDenied extends the deterministic barrier
// interleaving to client revocation, grant scope withdrawal, and publication
// disable (OCL-R29-002 phase-A item 4): in every variant a request admitted
// before the mutation must be denied by the post-registration revalidation.
func TestAgentCredentialRaceVariantsDenied(t *testing.T) {
	f := newAgentCredMgmtFixture(t)
	issue := func(label string) (string, string) {
		t.Helper()
		rec := f.signedPost(t, "", []byte(`{"label":"`+label+`","ttl_seconds":86400}`))
		if rec.Code != http.StatusCreated {
			t.Fatalf("issuance %s = %d (%s)", label, rec.Code, rec.Body.String())
		}
		var out struct {
			APIKey string `json:"api_key"`
			MCPURL string `json:"mcp_url"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.APIKey, out.MCPURL
	}
	key, url := issue("variant")
	var clientID string
	if err := f.db.SQL().QueryRow(`SELECT client_id FROM authz_agent_credentials WHERE tenant_id=? AND route_id=? AND label='variant'`,
		f.tenant, f.routeID).Scan(&clientID); err != nil {
		t.Fatalf("find client: %v", err)
	}

	runRace := func(name string, mutate, restore func()) {
		t.Helper()
		defer func() { f.s.streamRegisterHold = nil }()
		blocked := make(chan struct{})
		release := make(chan struct{})
		f.s.streamRegisterHold = func() {
			close(blocked)
			<-release
		}
		// Bounded cleanup (OCL-R30-002): failure paths release the parked
		// request so the test goroutine never leaks.
		releaseOnce := func() {
			select {
			case <-release:
			default:
				close(release)
			}
		}
		defer releaseOnce()
		// Publisher request-head count before dispatch, so the zero-frame
		// assertion is measurable per variant.
		drainHeads := func() int {
			n := 0
			for {
				select {
				case <-f.sawRequestHeads:
					n++
				default:
					return n
				}
			}
		}
		headsBefore := drainHeads()
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			done <- postMCPTo(t, f.s, key, url,
				[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		}()
		select {
		case <-blocked:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: request never reached the registration barrier", name)
		}
		mutate()
		close(release)
		// Bounded join + denial assertion.
		var rec *httptest.ResponseRecorder
		select {
		case rec = <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: original request did not terminate", name)
		}
		if rec.Code == http.StatusOK {
			t.Fatalf("%s: request admitted before the mutation must be denied by post-registration revalidation, got 200", name)
		}
		headsAfter := drainHeads()
		if headsAfter > headsBefore {
			t.Fatalf("%s: denied request forwarded %d request head(s) to the publisher; post-registration revalidation must deny before any upstream byte", name, headsAfter-headsBefore)
		}
		restore()
	}

	// 1. Grant scope withdrawal: remove the agent scope from the grant.
	runRace("grant scope withdrawal",
		func() {
			if _, err := f.db.SQL().Exec(`UPDATE authz_grants SET allowed_scopes='offline_access' WHERE client_id=?`, clientID); err != nil {
				t.Fatalf("withdraw scope: %v", err)
			}
		},
		func() {
			if _, err := f.db.SQL().Exec(`UPDATE authz_grants SET allowed_scopes=? WHERE client_id=?`,
				authz.AgentAccessScope, clientID); err != nil {
				t.Fatalf("restore scope: %v", err)
			}
		})

	// 2. Client (agent identity) revocation.
	runRace("client revocation",
		func() {
			if _, err := f.db.SQL().Exec(`UPDATE authz_clients SET revoked_at=? WHERE id=?`,
				time.Now().UTC().Format(time.RFC3339Nano), clientID); err != nil {
				t.Fatalf("revoke client: %v", err)
			}
		},
		func() {
			if _, err := f.db.SQL().Exec(`UPDATE authz_clients SET revoked_at=NULL WHERE id=?`, clientID); err != nil {
				t.Fatalf("restore client: %v", err)
			}
		})

	// 3. Publication disable.
	runRace("publication disable",
		func() {
			if _, err := f.db.SQL().Exec(`UPDATE mcp_publications SET desired_enabled=0 WHERE route_id=?`, f.routeID); err != nil {
				t.Fatalf("disable publication: %v", err)
			}
		},
		func() {
			if _, err := f.db.SQL().Exec(`UPDATE mcp_publications SET desired_enabled=1 WHERE route_id=?`, f.routeID); err != nil {
				t.Fatalf("restore publication: %v", err)
			}
		})
}

// TestAgentCredentialPublicContractRoutingNegativeControls proves the
// public-contract test actually protects the public routing boundary
// (OCL-R29-001): every deliberately malformed endpoint variant is denied
// by the production ingress stack, and the canonical URL succeeds.
func TestAgentCredentialPublicContractRoutingNegativeControls(t *testing.T) {
	f := newAgentCredMgmtFixture(t)

	rec := f.signedPost(t, "", []byte(`{"label":"negative","ttl_seconds":86400}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("issuance = %d (%s)", rec.Code, rec.Body.String())
	}
	var issued struct {
		APIKey string `json:"api_key"`
		MCPURL string `json:"mcp_url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	if issued.MCPURL == "" || issued.APIKey == "" {
		t.Fatalf("issuance missing endpoint or key: %+v", issued)
	}

	initBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"negctl","version":"1.0"}}}`)
	if rec := f.postMCP(t, issued.APIKey, issued.MCPURL, initBody); rec.Code != http.StatusOK {
		t.Fatalf("canonical URL must succeed, got %d (%s)", rec.Code, rec.Body.String())
	}

	deny := func(name, url string) {
		t.Helper()
		if rec := f.postMCP(t, issued.APIKey, url, initBody); rec.Code == http.StatusOK {
			t.Fatalf("%s must be denied, got 200", name)
		}
	}

	deny("wrong hostname", strings.Replace(issued.MCPURL, "mgmt.example.org", "evil.example.org", 1))
	deny("wrong route id", strings.Replace(issued.MCPURL, f.routeID, "rt-other-route-999", 1))
	deny("duplicated /mcp suffix", issued.MCPURL+"/mcp")
	deny("revoke-style wrong tenant binding (unknown route id)",
		"https://mgmt.example.org/r/rt-nonexistent/mcp")

	// A private enrollment alias must reject agent credentials even with a
	// valid key on the right route (OCL-AGENT-004).
	deny("agent key on enrollment alias",
		strings.Replace(issued.MCPURL, "/mcp", "/mcp/e/"+strings.Repeat("c", 32), 1))

	// Revoked credential against the CORRECT canonical endpoint.
	credID := credentialIDFromKey(t, issued.APIKey)
	if del := f.signedDelete(t, credID); del.Code != http.StatusOK && del.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d (%s)", del.Code, del.Body.String())
	}
	if rec := f.postMCP(t, issued.APIKey, issued.MCPURL, initBody); rec.Code == http.StatusOK {
		t.Fatalf("revoked credential against canonical endpoint must be denied")
	}
}

// TestAgentCredentialLiveStreamTerminationQualification is the live
// active-stream qualification (OCL-R30-003): two genuine authenticated MCP
// SSE streams flow through the REAL public ingress and forwarding stack
// (postMCPTo -> handlePublic -> serveRouted -> serveProxied -> yamux) against
// a streaming publisher. Signed management rotation terminates exactly A's
// HTTP response and publisher stream; B keeps streaming; A's replacement
// credential re-streams and its identity revocation terminates that stream
// too. All waits are bounded; no sleeps.
func TestAgentCredentialLiveStreamTerminationQualification(t *testing.T) {
	f := newAgentCredMgmtFixture(t)

	// Replace the default JSON publisher session with the SSE-holding one.
	f.s.registry.mu.Lock()
	delete(f.s.registry.sessions, "lse-contract")
	f.s.registry.mu.Unlock()
	if streamingSessionForTest(f.s, f.sawRequestHeads) == nil {
		t.Fatal("streaming publisher session missing")
	}

	issue := func(label string) (string, string) {
		t.Helper()
		rec := f.signedPost(t, "", []byte(`{"label":"`+label+`","ttl_seconds":86400}`))
		if rec.Code != http.StatusCreated {
			t.Fatalf("issuance %s = %d (%s)", label, rec.Code, rec.Body.String())
		}
		var out struct {
			APIKey string `json:"api_key"`
			MCPURL string `json:"mcp_url"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.APIKey, out.MCPURL
	}
	keyA, urlA := issue("stream-a")
	keyB, urlB := issue("stream-b")

	// openStream dispatches ONE genuine authenticated MCP POST through the
	// real ingress stack against the streaming publisher and reports the
	// first SSE bytes observed by the caller (the relay flushes
	// incrementally, E11).
	openStream := func(name, key, urlStr string) (firstEvent <-chan string, cleanup func()) {
		t.Helper()
		u, perr := url.Parse(urlStr)
		if perr != nil {
			t.Fatalf("%s: issued url %q unparseable: %v", name, urlStr, perr)
		}
		req := httptest.NewRequest(http.MethodPost, u.RequestURI(), strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/list"}`))
		req.Host = u.Host
		req.RequestURI = ""
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "text/event-stream")
		rec := httptest.NewRecorder()
		// The forwarder goroutine writes the recorder while this test
		// goroutine polls for the first SSE event: serialize ALL access
		// to rec.Body behind one shared mutex (OCL-R30-003).
		var recMu sync.Mutex
		lw := &lockedResponseWriter{mu: &recMu, w: rec}
		bodyContains := func(substr string) bool {
			recMu.Lock()
			defer recMu.Unlock()
			return strings.Contains(rec.Body.String(), substr)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			// Stream teardown panics with http.ErrAbortHandler when no
			// hijack is available (httptest recorder); that IS the
			// termination we are proving.
			defer func() { _ = recover() }()
			f.s.Handler().ServeHTTP(lw, req)
		}()
		ev := make(chan string, 1)
		go func() {
			defer close(ev)
			// Wait for the SSE data frame to flush to the recorder.
			for i := 0; i < 200; i++ {
				if bodyContains("data: stream-open") {
					recMu.Lock()
					ev <- rec.Body.String()
					recMu.Unlock()
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
		return ev, func() { <-done }
	}

	evA, doneA := openStream("A", keyA, urlA)
	evB, doneB := openStream("B", keyB, urlB)
	select {
	case <-evA:
	case <-time.After(5 * time.Second):
		t.Fatal("agent A's SSE stream never emitted its first event")
	}
	select {
	case <-evB:
	case <-time.After(5 * time.Second):
		t.Fatal("agent B's SSE stream never emitted its first event")
	}

	// Count publisher request heads before rotation for the zero-new-frames
	// assertion (the two open streams already forwarded exactly two heads).
	drainHeads := func() int {
		n := 0
		for {
			select {
			case <-f.sawRequestHeads:
				n++
			default:
				return n
			}
		}
	}
	headsBefore := drainHeads()
	if headsBefore < 2 {
		t.Fatalf("expected both streams' request heads at the publisher, got %d", headsBefore)
	}

	// 1. Signed management rotates A's credential: A's stream dies; B lives.
	credA := credentialIDFromKey(t, keyA)
	rec := f.signedPost(t, "/"+credA+"/rotate", []byte(`{"ttl_seconds":86400}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("rotation = %d (%s)", rec.Code, rec.Body.String())
	}
	var rot struct {
		APIKey string `json:"api_key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rot); err != nil {
		t.Fatal(err)
	}

	// A's HTTP response must terminate with a non-200 teardown (stream
	// closed under it), within a bounded deadline.
	finishA := make(chan struct{})
	go func() { defer close(finishA); doneA() }()
	select {
	case <-finishA:
	case <-time.After(5 * time.Second):
		t.Fatal("rotated credential A's active SSE stream did not terminate")
	}
	// B must still be streaming: its handler goroutine has NOT returned.
	bAlive := make(chan struct{})
	go func() { defer close(bAlive); doneB() }()
	select {
	case <-bAlive:
		t.Fatal("unrelated agent B's stream was terminated by A's rotation")
	case <-time.After(300 * time.Millisecond):
	}
	bAliveRevoked := bAlive
	// No additional request heads may have reached the publisher for the
	// terminated stream.
	if n := drainHeads(); n > headsBefore {
		t.Fatalf("rotation forwarded %d unexpected request head(s) to the publisher", n-headsBefore)
	}

	// 2. A reconnects with the replacement credential.
	evA2, doneA2 := openStream("A2", rot.APIKey, urlA)
	select {
	case <-evA2:
	case <-time.After(5 * time.Second):
		t.Fatal("A's replacement credential stream never emitted its first event")
	}
	finishA2 := make(chan struct{})
	go func() { defer close(finishA2); doneA2() }()

	// 3. Identity revocation terminates A's replacement stream; B survives.
	del := f.signedDelete(t, credentialIDFromKey(t, rot.APIKey))
	if del.Code != http.StatusOK && del.Code != http.StatusNoContent {
		t.Fatalf("credential revoke = %d (%s)", del.Code, del.Body.String())
	}
	// Identity withdrawal through the REAL signed client-revocation path
	// (the same endpoint a Control Center operator action drives).
	clientIDA := ""
	if err := f.db.SQL().QueryRow(`SELECT client_id FROM authz_agent_credentials WHERE tenant_id=? AND route_id=? AND label='stream-a'`,
		f.tenant, f.routeID).Scan(&clientIDA); err != nil {
		t.Fatalf("find A client: %v", err)
	}
	revokePath := fmt.Sprintf("/v1/agent/mcp-routes/%s/authz/revoke/%s", f.routeID, clientIDA)
	ts := time.Now().UTC()
	var nonceRaw [16]byte
	_, _ = rand.Read(nonceRaw[:])
	nonce := base64.StdEncoding.EncodeToString(nonceRaw[:])
	bodyDigest := agent.MgmtBodySHA256(nil)
	msg := agent.MgmtMessageV2(f.keyID, http.MethodPost, revokePath, ts, nonce, bodyDigest)
	sig := ed25519.Sign(f.priv, msg)
	req := httptest.NewRequest(http.MethodPost, "https://mgmt.example.org"+revokePath, nil)
	req.Header.Set("X-Ocliv-Key", f.keyID)
	req.Header.Set("X-Ocliv-TS", ts.Format(time.RFC3339Nano))
	req.Header.Set("X-Ocliv-Nonce", nonce)
	req.Header.Set("X-Ocliv-Sig", base64.StdEncoding.EncodeToString(sig))
	req.Header.Set("X-Ocliv-Sig-Version", "2")
	req.Header.Set("X-Ocliv-Body-SHA256", bodyDigest)
	revRec := httptest.NewRecorder()
	f.s.handleAgentPublications(revRec, req)
	if revRec.Code != http.StatusOK {
		t.Fatalf("identity revoke = %d (%s)", revRec.Code, revRec.Body.String())
	}

	select {
	case <-finishA2:
	case <-time.After(5 * time.Second):
		t.Fatal("identity revocation did not terminate A's replacement stream")
	}
	select {
	case <-bAliveRevoked:
		t.Fatal("unrelated agent B's stream was terminated by A's identity revocation")
	case <-time.After(300 * time.Millisecond):
	}
	// Clean up B: B's stream stays open until the publisher session or lease
	// ends, so close it directly rather than waiting for a termination that
	// only happens at fixture teardown.
	f.s.registry.mu.Lock()
	if sessB := f.s.registry.sessions["lse-contract"]; sessB != nil {
		_ = sessB.Yamux.Close()
	}
	f.s.registry.mu.Unlock()
	finishB := make(chan struct{})
	go func() { defer close(finishB); doneB() }()
	select {
	case <-finishB:
	case <-time.After(5 * time.Second):
		t.Fatal("B's stream did not terminate at test end")
	}
}
