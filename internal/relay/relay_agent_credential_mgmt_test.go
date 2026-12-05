package relay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/agent"
	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/identity"
	"github.com/B-A-M-N/ocliv/internal/protocol"
	"github.com/B-A-M-N/ocliv/internal/store"
	"github.com/hashicorp/yamux"
)

// OCL-R28-001/002 acceptance: exercise the REAL signed management POST
// endpoint for agent credential issuance and rotation. Valid issuance must
// return 201 with an immediately usable key; duplicate fields, malformed
// JSON, oversized bodies, unknown fields, and trailing data must return 400
// without creating credentials. The returned mcp_url must be the canonical
// route MCP URL (no duplicated /mcp suffix).
type agentCredMgmtFixture struct {
	s       *Server
	db      *store.DB
	st      *authz.SQLStore
	priv    ed25519.PrivateKey
	keyID   string
	tenant  string
	routeID string
	// Synthetic upstream MCP server + secret-containment probe.
	upstream           *httptest.Server
	upstreamAuthHeader string
	// dbPathValue retains the on-disk DB file so the restart simulation can
	// reopen it (newLifecycleServer uses t.TempDir()).
	dbPathValue string
	// sawRequestHeads records every request head that actually reached the
	// publisher's yamux transport (OCL-R29-003 containment evidence).
	sawRequestHeads chan protocol.RequestHead
}

func newAgentCredMgmtFixture(t *testing.T) *agentCredMgmtFixture {
	t.Helper()
	tenant, routeID := "t-mgmt", "rt-mgmt"
	kp, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	keyID := "key-" + string(kp.ID())
	// The lifecycle server provides a real Server (authz manager, mux, DB).
	// Use a fixture-owned DB path so the restart simulation can reopen it.
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "ocliv.db")
	db2, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db2.Close() })
	s2, err := New(Options{DB: db2, Namespace: "mgmt.example.org", RelayHost: "mgmt.example.org"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Seed the mgmt fixture's authority rows so agentKeyAuth's lookupKey and
	// the ownership checks resolve.
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db2.SQL().Exec(`INSERT INTO tenants(id, status, created_at) VALUES(?,?,?)`, tenant, "active", nowStr); err != nil {
		t.Fatal(err)
	}
	if _, err := db2.SQL().Exec(`INSERT INTO agent_keys(id, tenant_id, ed25519_public, status, created_at) VALUES(?,?,?,?,?)`,
		keyID, tenant, []byte(kp.Public()), "active", nowStr); err != nil {
		t.Fatal(err)
	}
	// A real ACTIVE persistent lease bound to the publication so requests
	// exercise the production public routing boundary (handlePublic ->
	// admitPathRoute -> resolveMCPRouteID -> admitRoutedLease), not a test
	// shortcut. Persistent=1 mirrors a hosted MCP publication's lease so a
	// restart's reconcileBoot keeps it ACTIVE (reconnect_until=NULL).
	if _, err := db2.SQL().Exec(
		`INSERT INTO leases(id, tenant_id, agent_key_id, hostname, label, port, access_mode, generation, status, persistent, created_at)
		 VALUES('lse-contract', ?, ?, 'mgmt-upstream.test', 'agentmgmt-upstream', 3000, 'mcp_managed_oauth', 1, 'ACTIVE', 1, ?)`,
		tenant, keyID, nowStr); err != nil {
		t.Fatal(err)
	}
	if _, err := db2.SQL().Exec(
		`INSERT INTO mcp_publications(route_id, external_host, lease_id, profile, pub_name, tenant_id, owner_key_id, created_at, updated_at, verified_at, desired_enabled)
		 VALUES(?,?,'lse-contract',?,?,?,?,?,?,?,1)`,
		routeID, "mgmt.example.org", "managed-oauth", "agentmgmt", tenant, keyID, nowStr, nowStr, nowStr,
	); err != nil {
		t.Fatal(err)
	}
	s2.mcpHost = "mgmt.example.org"
	s2.mcpPort = 0
	st := authz.NewSQLStore(db2.SQL())
	f := &agentCredMgmtFixture{s: s2, db: db2, st: st, priv: kp.Private(), keyID: keyID, tenant: tenant, routeID: routeID, dbPathValue: dbPath,
		sawRequestHeads: make(chan protocol.RequestHead, 32)}
	// Synthetic upstream MCP server: implements initialize, tools/list, and
	// a harmless ocliv_synthetic_echo tools/call; records whether any
	// external Authorization header arrives (secret containment).
	upstreamMux := http.NewServeMux()
	upstreamMux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		f.upstreamAuthHeader = r.Header.Get("Authorization")
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			ID     json.Number `json:"id"`
			Method string      `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{
				"protocolVersion": "2025-03-26",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "synthetic-contract-mcp", "version": "1.0"},
			}
		case "tools/list":
			result = map[string]any{"tools": []any{map[string]any{
				"name":        "ocliv_synthetic_echo",
				"description": "harmless synthetic echo",
				"inputSchema": map[string]any{"type": "object"},
			}}}
		case "tools/call":
			result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "ping"}}}
		default:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	})
	f.upstream = httptest.NewServer(upstreamMux)
	t.Cleanup(f.upstream.Close)
	// Register the synthetic publisher session eagerly: the production
	// public path resolves the live session during admission
	// (admitRoutedLease -> liveSession), before any test shortcut runs.
	// The fixture capture channel records every request head that actually
	// reaches the publisher transport (containment evidence, OCL-R29-003).
	sessForContractTestCapture(s2, f.sawRequestHeads)
	return f
}

// dbPath returns the fixture database file path (relay restart simulation).
func (f *agentCredMgmtFixture) dbPath() string { return f.dbPathValue }

// rebindDB points the fixture server and store at a reopened DB. This is a
// DATABASE-REOPEN durability check only (OCL-R29-003): it does not recreate
// the server process, registries, publisher transport, or replay state —
// those require the compiled-artifact restart qualification. Initialization
// failures are propagated, never swallowed.
func (f *agentCredMgmtFixture) rebindDB(db *store.DB) error {
	am, err := newAuthzManager(db)
	if err != nil {
		return fmt.Errorf("reopen authz manager: %w", err)
	}
	f.s.authz = am
	f.s.db = db
	f.db = db
	f.st = am.Store()
	return nil
}

// newServerOnDB builds a FRESH relay Server over an opened database,
// including a new stream registry and publisher session. Combined with
// rebindDB it lets tests simulate a relay process restart against the same
// on-disk state (OCL-R29-003): the old server's in-memory state is dropped
// entirely and the publisher session is re-established.
func newServerOnDB(t *testing.T, db *store.DB) *Server {
	t.Helper()
	s, err := New(Options{DB: db, Namespace: "mgmt.example.org", RelayHost: "mgmt.example.org"})
	if err != nil {
		t.Fatalf("New on reopened DB: %v", err)
	}
	s.mcpHost = "mgmt.example.org"
	s.mcpPort = 0
	return s
}

// reconnectPublisher simulates the real publisher reconnect after a relay
// restart: resumeLease fences the lease to a new generation (the same
// production path handleConnect drives), and a fresh publisher session is
// registered at that generation.
func (f *agentCredMgmtFixture) reconnectPublisher(t *testing.T) {
	t.Helper()
	intent := LeaseIntent{LeaseID: "lse-contract", Persistent: true, Port: 3000, AccessMode: AccessModeMCPManaged}
	if _, err := f.s.resumeLease(f.tenant, f.keyID, intent); err != nil {
		t.Fatalf("resume lease: %v", err)
	}
	var gen uint64
	if err := f.db.SQL().QueryRow(`SELECT generation FROM leases WHERE id='lse-contract'`).Scan(&gen); err != nil {
		t.Fatalf("read generation: %v", err)
	}
	sess := sessForContractTest(f.s)
	if sess == nil {
		t.Fatal("publisher session missing after reconnect")
	}
	f.s.registry.mu.Lock()
	f.s.registry.sessions["lse-contract"] = &Session{
		LeaseID: "lse-contract", Generation: gen, Yamux: sess.Yamux,
		Budget: f.s.budgets.For("lse-contract"), closed: make(chan struct{}),
	}
	f.s.registry.mu.Unlock()
}

// serveManagedMCPForTest drives the real managed admission + forwarding path
// for one Bearer-authenticated MCP request against the fixture's route. The
// "publisher" is a fake agent process speaking the wire protocol against the
// fixture's synthetic upstream MCP semantics.
func (s *Server) serveManagedMCPForTest(w http.ResponseWriter, r *http.Request, routeID, tenant string) {
	t := &routeTarget{
		LeaseID: "lse-contract", Generation: 1,
		AccessMode: AccessModeMCPManaged, Hostname: s.mcpHost,
		MCPProfile: IngressMCPManaged, MCPVerified: true, ViaPathRoute: true,
		TenantID: tenant, RouteID: routeID,
	}
	principal, err := s.authorizeManaged(r, tenant, routeID)
	if err != nil {
		s.recordManagedBearerRejectionObservation(t, r)
		s.writeManagedBearerChallenge(w, r, t)
		return
	}
	mcpMethod := peekMCPMethodName(r)
	r.Header.Del("Authorization")
	cw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK, capturePreview: mcpMethod != ""}
	s.serveProxied(cw, r, t, sessForContractTest(s), false, false, principal)
	s.recordManagedMCPObservation(t, principal.Subject, mcpMethod, "", false, cw.status, cw.Header().Get("Content-Type"), cw.preview.Bytes())
}

// sessForContractTest registers (idempotently) a synthetic publisher session
// bound to the contract test's lease; the session's yamux peer runs a fake
// agent that answers requests with synthetic MCP JSON-RPC responses.
func sessForContractTest(s *Server) *Session {
	return sessForContractTestCapture(s, nil)
}

// sessForContractTestCapture is sessForContractTest with an optional head
// capture channel for containment / stream-termination assertions.
func sessForContractTestCapture(s *Server, sawHeads chan<- protocol.RequestHead) *Session {
	const leaseID = "lse-contract"
	s.registry.mu.Lock()
	if cur, ok := s.registry.sessions[leaseID]; ok {
		s.registry.mu.Unlock()
		return cur
	}
	s.registry.mu.Unlock()
	a, b := net.Pipe()
	rys, err := yamux.Client(a, yamux.DefaultConfig())
	if err != nil {
		return nil
	}
	ays, err := yamux.Server(b, yamux.DefaultConfig())
	if err != nil {
		return nil
	}
	go fakeAgentResponder(ays, sawHeads)
	sess := &Session{LeaseID: leaseID, Generation: 1, Yamux: rys,
		Budget: s.budgets.For(leaseID), closed: make(chan struct{})}
	s.registry.mu.Lock()
	s.registry.sessions[leaseID] = sess
	s.registry.mu.Unlock()
	return sess
}

// fakeAgentResponder is the publisher side of the tunnel: accept streams,
// read the request head + body frames, and emit a synthetic MCP JSON-RPC
// response bound to the request id. Every request head is reported on
// sawHeads so tests can assert exactly which requests reached the
// publisher transport (containment + stream-termination evidence).
func fakeAgentResponder(ays *yamux.Session, sawHeads chan<- protocol.RequestHead) {
	for {
		strm, err := ays.Accept()
		if err != nil {
			return
		}
		go func(strm net.Conn) {
			defer strm.Close()
			ftype, payload, err := protocol.ReadFrame(strm)
			if err != nil || ftype != protocol.FRequestHead {
				return
			}
			var head protocol.RequestHead
			if err := json.Unmarshal(payload, &head); err != nil {
				return
			}
			// Containment evidence (OCL-R29-003): record every request head
			// that actually reaches the publisher transport.
			if sawHeads != nil {
				sawHeads <- head
			}
			// Drain request body frames until REQUEST_END.
			var body []byte
			for {
				ft, p, err := protocol.ReadFrame(strm)
				if err != nil {
					return
				}
				if ft == protocol.FRequestData {
					body = append(body, p...)
				}
				if ft == protocol.FRequestEnd {
					break
				}
			}
			respBody := syntheticMCPResponse(body)
			rh := protocol.ResponseHead{
				Type: "response_head", Proto: "HTTP/1.1", RequestID: head.RequestID,
				Status: http.StatusOK,
				Headers: map[string]string{
					"Content-Type":   "application/json",
					"Content-Length": fmt.Sprint(len(respBody)),
				},
				BodyKnown: true, BodyLen: int64(len(respBody)),
			}
			rhRaw, _ := protocol.MarshalJSON(rh)
			if err := protocol.WriteFrame(strm, protocol.FResponseHead, rhRaw); err != nil {
				return
			}
			if err := protocol.WriteFrame(strm, protocol.FResponseData, respBody); err != nil {
				return
			}
			end := protocol.EndFrame{Type: "response_end"}
			endRaw, _ := protocol.MarshalJSON(end)
			_ = protocol.WriteFrame(strm, protocol.FResponseEnd, endRaw)
		}(strm)
	}
}

// syntheticMCPResponse implements the fake local MCP server semantics:
// initialize, tools/list (one harmless synthetic tool), tools/call echo.
func syntheticMCPResponse(requestBody []byte) []byte {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if err := json.Unmarshal(requestBody, &req); err != nil {
		return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}`)
	}
	var result any
	switch req.Method {
	case "initialize":
		result = map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "synthetic-contract-mcp", "version": "1.0"},
		}
	case "tools/list":
		result = map[string]any{"tools": []any{map[string]any{
			"name":        "ocliv_synthetic_echo",
			"description": "harmless synthetic echo",
			"inputSchema": map[string]any{"type": "object"},
		}}}
	case "tools/call":
		result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "ping"}}}
	default:
		out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
		return out
	}
	out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	return out
}

// signedPost sends a signed POST to the agent-credential management route,
// using the same signature version as the control client.
func (f *agentCredMgmtFixture) signedPost(t *testing.T, suffix string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	path := fmt.Sprintf("/v1/agent/mcp-routes/%s/authz/agent-credentials%s", f.routeID, suffix)
	ts := time.Now().UTC()
	var nonceRaw [16]byte
	_, _ = rand.Read(nonceRaw[:])
	nonce := base64.StdEncoding.EncodeToString(nonceRaw[:])
	req := httptest.NewRequest(http.MethodPost, "https://mgmt.example.org"+path, bytes.NewReader(body))
	message := agent.MgmtMessage(f.keyID, http.MethodPost, path, ts, nonce)
	if len(body) > 0 {
		bodyDigest := agent.MgmtBodySHA256(body)
		message = agent.MgmtMessageV2(f.keyID, http.MethodPost, path, ts, nonce, bodyDigest)
		req.Header.Set("X-Ocliv-Sig-Version", "2")
		req.Header.Set("X-Ocliv-Body-SHA256", bodyDigest)
		req.Header.Set("Content-Type", "application/json")
	}
	sig := ed25519.Sign(f.priv, message)
	req.Header.Set("X-Ocliv-Key", f.keyID)
	req.Header.Set("X-Ocliv-TS", ts.Format(time.RFC3339Nano))
	req.Header.Set("X-Ocliv-Nonce", nonce)
	req.Header.Set("X-Ocliv-Sig", base64.StdEncoding.EncodeToString(sig))
	rec := httptest.NewRecorder()
	f.s.handleAgentPublications(rec, req)
	return rec
}

// OCL-R28-001/002: the real signed endpoint accepts valid JSON, rejects
// malformed variants with 400 and no state change, and returns a canonical
// MCP URL usable without modification.
func TestAgentCredentialSignedManagementEndpoint(t *testing.T) {
	f := newAgentCredMgmtFixture(t)

	// Valid issuance through the REAL signed POST.
	rec := f.signedPost(t, "", []byte(`{"label":"hermes","ttl_seconds":86400}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid issuance = %d (%s), want 201", rec.Code, rec.Body.String())
	}
	var issued struct {
		Credential      map[string]any `json:"credential"`
		APIKey          string         `json:"api_key"`
		MCPURL          string         `json:"mcp_url"`
		MCPClientConfig struct {
			MCPServers map[string]struct {
				URL string `json:"url"`
			} `json:"mcpServers"`
		} `json:"mcp_client_config"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil {
		t.Fatalf("decode issuance: %v", err)
	}
	if issued.APIKey == "" || !authz.IsAgentKeyFormat(issued.APIKey) {
		t.Fatalf("issuance must return a raw agent key")
	}
	wantURL := routeURLFor(f.s.mcpHost, f.s.mcpPort, f.routeID)
	if issued.MCPURL != wantURL {
		t.Fatalf("mcp_url = %q, want canonical %q (no duplicated /mcp)", issued.MCPURL, wantURL)
	}
	for name, srv := range issued.MCPClientConfig.MCPServers {
		if srv.URL != wantURL {
			t.Fatalf("client config for %q embeds %q, want %q", name, srv.URL, wantURL)
		}
	}
	// The issued key validates immediately against the store.
	if _, err := f.st.ValidateAgentCredential(issued.APIKey, f.tenant, f.routeID, time.Now().UTC()); err != nil {
		t.Fatalf("issued key must validate immediately: %v", err)
	}

	// Rotation through the REAL signed POST.
	credID, _ := issued.Credential["id"].(string)
	if credID == "" {
		t.Fatalf("issuance must return credential.id")
	}
	rec = f.signedPost(t, "/"+credID+"/rotate", []byte(`{"ttl_seconds":86400}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid rotation = %d (%s), want 201", rec.Code, rec.Body.String())
	}
	var rotated struct {
		APIKey string `json:"api_key"`
		MCPURL string `json:"mcp_url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rotated); err != nil {
		t.Fatalf("decode rotation: %v", err)
	}
	if rotated.MCPURL != wantURL {
		t.Fatalf("rotation mcp_url = %q, want %q", rotated.MCPURL, wantURL)
	}
	if _, err := f.st.ValidateAgentCredential(rotated.APIKey, f.tenant, f.routeID, time.Now().UTC()); err != nil {
		t.Fatalf("rotated key must validate: %v", err)
	}
	if _, err := f.st.ValidateAgentCredential(issued.APIKey, f.tenant, f.routeID, time.Now().UTC()); err == nil {
		t.Fatalf("previous key must be denied after rotation")
	}

	// Control Center rotates with a signed bodyless POST and the default TTL.
	replacementID := authz.AgentKeyCredentialID(rotated.APIKey)
	rec = f.signedPost(t, "/"+replacementID+"/rotate", []byte(" "))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("rotation with whitespace instead of JSON status = %d, want 400", rec.Code)
	}
	rec = f.signedPost(t, "/"+replacementID+"/rotate", nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("bodyless signed rotation status = %d, want 201", rec.Code)
	}
	if _, err := f.st.ValidateAgentCredential(rotated.APIKey, f.tenant, f.routeID, time.Now().UTC()); err == nil {
		t.Fatal("previous key must be denied after bodyless rotation")
	}

	// Rejection matrix: every malformed variant returns 400 and creates
	// nothing.
	var before int
	if err := f.db.SQL().QueryRow(`SELECT COUNT(*) FROM authz_agent_credentials`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		body string
	}{
		{"duplicate label", `{"label":"x","label":"y"}`},
		{"case-variant duplicate", `{"label":"x","Label":"y"}`},
		{"trailing data", `{"label":"x"} extra`},
		{"non-object null", `null`},
		{"non-object array", `[1,2]`},
		{"unknown field", `{"label":"x","bogus":1}`},
		{"malformed", `{"label":`},
		{"sub-minute ttl", `{"label":"x","ttl_seconds":30}`},
		{"negative ttl", `{"label":"x","ttl_seconds":-5}`},
	}
	for _, tc := range cases {
		rec := f.signedPost(t, "", []byte(tc.body))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d (%s), want 400", tc.name, rec.Code, rec.Body.String())
		}
	}
	// Oversized body (> 16 KiB) rejected.
	big := bytes.Repeat([]byte("a"), 17*1024)
	rec = f.signedPost(t, "", big)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized body: status = %d, want 400", rec.Code)
	}
	var after int
	if err := f.db.SQL().QueryRow(`SELECT COUNT(*) FROM authz_agent_credentials`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("rejected requests must not create credentials: before=%d after=%d", before, after)
	}
}

// streamingAgentResponder is the publisher side of the tunnel for SSE
// qualification (OCL-R30-003): accept streams, read the request head + body
// frames, emit an SSE response head + one data event, and HOLD the stream
// open until the transport closes. Every request head is reported on
// sawHeads so the test can count exactly which requests reached the
// publisher transport.
func streamingAgentResponder(ays *yamux.Session, sawHeads chan<- protocol.RequestHead) {
	for {
		strm, err := ays.Accept()
		if err != nil {
			return
		}
		go func(strm net.Conn) {
			defer strm.Close()
			ftype, payload, err := protocol.ReadFrame(strm)
			if err != nil || ftype != protocol.FRequestHead {
				return
			}
			var head protocol.RequestHead
			if err := json.Unmarshal(payload, &head); err != nil {
				return
			}
			if sawHeads != nil {
				sawHeads <- head
			}
			// Drain request body frames until REQUEST_END.
			for {
				ft, _, err := protocol.ReadFrame(strm)
				if err != nil {
					return
				}
				if ft == protocol.FRequestEnd {
					break
				}
			}
			rh := protocol.ResponseHead{
				Type: "response_head", Proto: "HTTP/1.1", RequestID: head.RequestID,
				Status:  http.StatusOK,
				Headers: map[string]string{"Content-Type": "text/event-stream"},
			}
			rhRaw, _ := protocol.MarshalJSON(rh)
			if err := protocol.WriteFrame(strm, protocol.FResponseHead, rhRaw); err != nil {
				return
			}
			if err := protocol.WriteFrame(strm, protocol.FResponseData, []byte("data: stream-open\n\n")); err != nil {
				return
			}
			// Hold the SSE stream open until revocation closes the yamux
			// stream (the production stream lifecycle terminates it).
			for {
				if _, _, err := protocol.ReadFrame(strm); err != nil {
					return
				}
			}
		}(strm)
	}
}

// streamingSessionForTest registers a streaming (SSE-holding) publisher
// session for the contract-test lease, bypassing the normal JSON responder.
func streamingSessionForTest(s *Server, sawHeads chan<- protocol.RequestHead) *Session {
	const leaseID = "lse-contract"
	s.registry.mu.Lock()
	if cur, ok := s.registry.sessions[leaseID]; ok {
		s.registry.mu.Unlock()
		return cur
	}
	s.registry.mu.Unlock()
	a, b := net.Pipe()
	rys, err := yamux.Client(a, yamux.DefaultConfig())
	if err != nil {
		return nil
	}
	ays, err := yamux.Server(b, yamux.DefaultConfig())
	if err != nil {
		return nil
	}
	go streamingAgentResponder(ays, sawHeads)
	sess := &Session{LeaseID: leaseID, Generation: 1, Yamux: rys,
		Budget: s.budgets.For(leaseID), closed: make(chan struct{})}
	s.registry.mu.Lock()
	s.registry.sessions[leaseID] = sess
	s.registry.mu.Unlock()
	return sess
}
