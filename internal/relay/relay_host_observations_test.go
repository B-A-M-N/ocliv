package relay

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
)

func TestManagedDenialDoesNotWaitForPartialRequestBody(t *testing.T) {
	f := newAgentCredMgmtFixture(t)
	srv := httptest.NewServer(f.s.Handler())
	defer srv.Close()
	conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "POST /r/%s/mcp HTTP/1.1\r\nHost: mgmt.example.org\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{", f.routeID); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("denial waited for the rest of a partial body: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d, want 401", resp.StatusCode)
	}
}

func TestMCPFailedResultsArePersistedConsistently(t *testing.T) {
	db := backupTestDB(t, t.TempDir())
	mgr, err := newAuthzManager(db)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{db: db, authz: mgr, mcpHost: "relay.example", mcpPort: 443}
	fp := jsonRPCIDFingerprint(json.RawMessage(`1`))
	for _, tc := range []struct{ name, payload string }{
		{"rpc", `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"failed"}}`},
		{"application", `{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":true}}`},
	} {
		for _, sse := range []bool{true, false} {
			route := fmt.Sprintf("%s-%t", tc.name, sse)
			body, contentType := []byte(tc.payload), "application/json"
			var evidence *mcpResponseEvidence
			if sse {
				stream := &mcpSSEObserver{expectedID: fp, method: "tools/call"}
				stream.write([]byte("data: " + tc.payload + "\n\n"))
				stream.finish(true)
				evidence = stream.evidence(true)
				body, contentType = nil, "text/event-stream"
			}
			srv.recordManagedMCPObservationOutcome(&routeTarget{TenantID: "t1", RouteID: route}, mcpObservationOutcome{
				clientID: "cli_1", credentialKind: "agent", method: "tools/call", protoVersion: "2026-11",
				exchangeID: "exchange", publisherGeneration: 1, publicationGeneration: 1, admittedAt: time.Now().UTC(),
				publicationIdentityAvailable: true, complete: true, requestFingerprint: fp, requestClassified: true,
				responseCommitted: true, incremental: evidence, statusCode: http.StatusOK, contentType: contentType,
				respPreview: body,
			})
			obs, err := mgr.Store().ListHostObservations("t1", route, 1)
			if err != nil || len(obs) != 1 {
				t.Fatalf("%s observations=%+v err=%v", route, obs, err)
			}
			if got := obs[0]; got.ResultCategory != "error" || got.TransportStatus != "ok" ||
				got.ApplicationSucceeded || !got.ProtocolValidated || !got.ResponseCorrelated {
				t.Fatalf("%s failed result persisted inconsistently: %+v", route, got)
			}
		}
	}
}

func TestMCPExchangeObservationCorrelationAndMethodValidation(t *testing.T) {
	makeFingerprint := func(id string) string {
		return jsonRPCIDFingerprint(json.RawMessage(id))
	}
	fp := makeFingerprint(`"req-a"`)

	_, _, correlated, valid, appOK := parseMCPJSONRPCResult("application/json",
		[]byte(`{"jsonrpc":"2.0","id":"req-a","result":{"tools":[]}}`), fp, "tools/list")
	if !correlated || !valid || !appOK {
		t.Fatalf("valid correlated tools/list not accepted: correlated=%v valid=%v app=%v", correlated, valid, appOK)
	}
	_, _, correlated, valid, _ = parseMCPJSONRPCResult("application/json",
		[]byte(`{"jsonrpc":"2.0","id":"other","result":{"tools":[]}}`), fp, "tools/list")
	if correlated || valid {
		t.Fatalf("mismatched response ID accepted: correlated=%v valid=%v", correlated, valid)
	}
	_, _, correlated, valid, appOK = parseMCPJSONRPCResult("application/json",
		[]byte(`{"jsonrpc":"2.0","id":"req-a","result":{"content":[],"isError":true}}`), fp, "tools/call")
	if !correlated || !valid || appOK {
		t.Fatalf("application error misclassified: correlated=%v valid=%v app=%v", correlated, valid, appOK)
	}
	_, _, correlated, valid, appOK = parseMCPJSONRPCResult("text/event-stream",
		[]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"other\",\"result\":{}}\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"req-a\",\"result\":{\"tools\":[]}}\n\n"), fp, "tools/list")
	if !correlated || !valid || !appOK {
		t.Fatalf("SSE parser failed to select correlated event: correlated=%v valid=%v app=%v", correlated, valid, appOK)
	}
	largeID := jsonRPCIDFingerprint(json.RawMessage(`9007199254740993`))
	_, _, correlated, valid, _ = parseMCPJSONRPCResult("application/json",
		[]byte(`{"jsonrpc":"2.0","id":9007199254740994,"result":{"tools":[]}}`), largeID, "tools/list")
	if correlated || valid {
		t.Fatal("large numeric response ID aliased the request ID")
	}
	_, _, correlated, valid, _ = parseMCPJSONRPCResult("application/json",
		[]byte(`{"jsonrpc":"2.0","id":"req-a","result":{"tools":[]},"error":{"code":1,"message":"bad"}}`), fp, "tools/list")
	if !correlated || valid {
		t.Fatal("response containing both result and error was accepted")
	}
	_, _, correlated, valid, _ = parseMCPJSONRPCResult("text/event-stream",
		[]byte("data: {\"jsonrpc\":\"2.0\",\"id\":\"req-a\",\"result\":{\"tools\":[]}}\n"), fp, "tools/list")
	if correlated || valid {
		t.Fatal("unterminated SSE event was accepted")
	}
	_, _, correlated, valid, _ = parseMCPJSONRPCResult("text/event-stream",
		[]byte("data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":\"req-a\",\ndata: \"result\":{\"tools\":[]}}\n\n"), fp, "tools/list")
	if !correlated || !valid {
		t.Fatal("multiline SSE event was not joined and validated")
	}
	duplicate := "data: {\"jsonrpc\":\"2.0\",\"id\":\"req-a\",\"result\":{\"tools\":[]}}\n\n"
	_, _, correlated, valid, _ = parseMCPJSONRPCResult("text/event-stream", []byte(duplicate+duplicate), fp, "tools/list")
	if correlated || valid {
		t.Fatal("duplicate correlated SSE replies were accepted")
	}
}

func TestMCPObservationRequiresMeaningfulDiscoveryResults(t *testing.T) {
	fingerprint := jsonRPCIDFingerprint(json.RawMessage(`1`))
	for _, tc := range []struct {
		method, result string
		valid          bool
	}{
		{"initialize", `{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"server","version":"1"}}`, true},
		{"initialize", `{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"","version":"1"}}`, false},
		{"tools/list", `{"tools":[{"name":"echo","inputSchema":{"type":"object"}}]}`, true},
		{"tools/list", `{"tools":[{"name":"echo"}]}`, false},
		{"tools/list", `{"tools":[null]}`, false},
	} {
		payload := `{"jsonrpc":"2.0","id":1,"result":` + tc.result + `}`
		for _, contentType := range []string{"application/json", "text/event-stream"} {
			body := payload
			if contentType == "text/event-stream" {
				body = "data: " + body + "\n\n"
			}
			_, _, correlated, valid, appOK := parseMCPJSONRPCResult(contentType, []byte(body), fingerprint, tc.method)
			if !correlated || valid != tc.valid || appOK != tc.valid {
				t.Fatalf("%s %s %s: correlated=%t validated=%t succeeded=%t", contentType, tc.method, tc.result, correlated, valid, appOK)
			}
		}
	}
}

func TestIncompleteMCPExchangeCannotAdvanceReadiness(t *testing.T) {
	db := backupTestDB(t, t.TempDir())
	mgr, err := newAuthzManager(db)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{db: db, authz: mgr, mcpHost: "relay.example", mcpPort: 443}
	fingerprint := jsonRPCIDFingerprint(json.RawMessage(`1`))
	srv.recordManagedMCPObservationOutcome(&routeTarget{TenantID: "t1", RouteID: "r1"}, mcpObservationOutcome{
		clientID: "cli_1", credentialKind: "agent", method: "tools/list", protoVersion: "2026-11",
		exchangeID: "exchange-1", publisherGeneration: 7, publicationGeneration: 3, admittedAt: time.Now().UTC(),
		publicationIdentityAvailable: true, requestFingerprint: fingerprint, requestClassified: true,
		responseCommitted: true, statusCode: http.StatusOK, contentType: "application/json",
		respPreview: []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`),
	})
	obs, err := mgr.Store().ListHostObservations("t1", "r1", 10)
	if err != nil || len(obs) != 1 {
		t.Fatalf("observations=%+v err=%v", obs, err)
	}
	if obs[0].TerminalOutcome != "incomplete" || obs[0].TransportStatus != "error" || obs[0].ResultCategory == "ok" {
		t.Fatalf("incomplete exchange recorded as success: %+v", obs[0])
	}
	summary := authz.SummarizeHostObservationsFiltered(true, true, obs, authz.HostObservationFilter{
		TenantID: "t1", RouteID: "r1", CanonicalURL: obs[0].CanonicalURL,
		PublicationGeneration: 3, PublisherGeneration: 7, MaxAge: time.Hour, Now: time.Now().UTC(),
	})
	if summary.ClientMCPObserved != "UNKNOWN" {
		t.Fatalf("incomplete exchange promoted: %+v", summary)
	}
}

func TestMCPIncrementalSSEObserverRetainsOnlyValidatedMetadata(t *testing.T) {
	fingerprint := jsonRPCIDFingerprint(json.RawMessage(`"expected"`))
	observer := &mcpSSEObserver{expectedID: fingerprint, method: "tools/list"}
	observer.write([]byte("data: {\"jsonrpc\":\"2.0\",\"id\":\"unrelated\",\"result\":{\"private\":\"discard me\"}}\r\n\r\n"))
	observer.write([]byte("event: message\r\ndata: {\"jsonrpc\":\"2.0\",\r\ndata: \"id\":\"expected\",\r\ndata: \"result\":{\"tools\":[]}}\r\n\r\n"))
	observer.finish(true)
	evidence := observer.evidence(true)
	if !evidence.correlated || !evidence.validated || !evidence.applicationSucceeded || observer.matches != 1 {
		t.Fatalf("incremental SSE result not validated: evidence=%+v matches=%d", evidence, observer.matches)
	}
	if len(observer.eventData) != 0 || len(observer.line) != 0 {
		t.Fatalf("event payload retained after processing: data=%d line=%d", len(observer.eventData), len(observer.line))
	}
	duplicate := &mcpSSEObserver{expectedID: fingerprint, method: "tools/list"}
	matched := []byte("data: {\"jsonrpc\":\"2.0\",\"id\":\"expected\",\"result\":{\"tools\":[]}}\n\n")
	duplicate.write(append(append([]byte{}, matched...), matched...))
	duplicate.finish(true)
	if duplicate.evidence(true).validated {
		t.Fatal("duplicate matching SSE replies accepted")
	}
	incomplete := &mcpSSEObserver{expectedID: fingerprint, method: "tools/list"}
	incomplete.write(matched[:len(matched)-2])
	incomplete.finish(true)
	if incomplete.evidence(true).validated {
		t.Fatal("unterminated SSE event accepted")
	}
	if observer.evidence(false).validated {
		t.Fatal("canceled exchange retained successful SSE proof")
	}
}

func TestMCPRequestObservationIsBoundedAndRestoresBody(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":"r-1","method":"tools/call","params":{"secret":"x"}}`)
	req := httptest.NewRequest(http.MethodPost, "https://relay.example/mcp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	meta := peekMCPRequestObservation(req)
	restored, err := io.ReadAll(req.Body)
	if err != nil || !bytes.Equal(restored, body) {
		t.Fatalf("body not restored: err=%v restored=%q", err, restored)
	}
	if !meta.classified || meta.method != "tools/call" || meta.fingerprint == "" {
		t.Fatalf("request envelope not classified: %+v", meta)
	}
	large := []byte(`{"jsonrpc":"2.0","id":"r-2","method":"tools/call","params":{"padding":"` + strings.Repeat("x", 5000) + `"}}`)
	largeReq := httptest.NewRequest(http.MethodPost, "https://relay.example/mcp", bytes.NewReader(large))
	largeReq.Header.Set("Content-Type", "application/json")
	if got := peekMCPRequestObservation(largeReq); got.classified || got.method != "" {
		t.Fatalf("oversized envelope was trusted: %+v", got)
	}
}

func TestHostReadinessRequiresCurrentPublisherAndCompleteIdentity(t *testing.T) {
	now := time.Now().UTC()
	base := authz.HostObservation{
		TenantID: "t1", RouteID: "r1", CanonicalURL: "https://relay.example/r/r1/mcp",
		ClientID: "cli-1", RequestFingerprint: strings.Repeat("a", 64),
		PublicationGeneration: 4, PublisherGeneration: 9, PublisherLeaseID: "lse-1", ExchangeID: "req-1",
		CredentialKind: "agent", AdmittedAt: now, TerminalOutcome: "complete", MCPOpKind: authz.MCPOpKindToolsCall,
		Stage: authz.StageClientMCPObserved, TransportStatus: "ok", ResultCategory: "ok", RequestClassified: true,
		ResponseCorrelated: true, ResponseCommitted: true, ProtocolValidated: true,
		ApplicationSucceeded: true, ObservedAt: now,
	}
	stale := base
	stale.PublisherGeneration = 8
	oldLease := base
	oldLease.PublisherLeaseID = "lse-replaced"
	missing := base
	missing.CanonicalURL = ""
	filtered := authz.SummarizeHostObservationsFiltered(true, true, []authz.HostObservation{stale, missing, oldLease}, authz.HostObservationFilter{
		TenantID: "t1", RouteID: "r1", CanonicalURL: base.CanonicalURL,
		PublicationGeneration: 4, PublisherGeneration: 9, PublisherLeaseID: "lse-1", MaxAge: time.Hour, Now: now,
	})
	if filtered.ClientMCPObserved != "UNKNOWN" || len(filtered.StagesObserved) != 2 {
		t.Fatalf("stale or incomplete observation advanced readiness: %+v", filtered)
	}
	current := base
	filtered = authz.SummarizeHostObservationsFiltered(true, true, []authz.HostObservation{current}, authz.HostObservationFilter{
		TenantID: "t1", RouteID: "r1", CanonicalURL: base.CanonicalURL,
		PublicationGeneration: 4, PublisherGeneration: 9, MaxAge: time.Hour, Now: now,
	})
	if filtered.ClientMCPObserved != "OBSERVED" {
		t.Fatalf("current complete observation not promoted: %+v", filtered)
	}
	legacy := base
	legacy.MCPOpKind = ""
	filtered = authz.SummarizeHostObservationsFiltered(true, true, []authz.HostObservation{legacy}, authz.HostObservationFilter{
		TenantID: "t1", RouteID: "r1", CanonicalURL: base.CanonicalURL,
		PublicationGeneration: 4, PublisherGeneration: 9, MaxAge: time.Hour, Now: now,
	})
	if filtered.ClientMCPObserved != "UNKNOWN" || !slices.Contains(filtered.HistoricalStagesObserved, authz.StageClientMCPObserved) {
		t.Fatalf("legacy MCP row was not kept historical: %+v", filtered)
	}
	oauth := authz.HostObservation{TenantID: "t1", RouteID: "r1", CanonicalURL: base.CanonicalURL,
		ClientID: "cli-1", ClientKind: "generic", Stage: authz.StageClientAuthorized,
		TransportStatus: "ok", ResultCategory: "ok", ObservedAt: now}
	filtered = authz.SummarizeHostObservationsFiltered(true, true, []authz.HostObservation{oauth}, authz.HostObservationFilter{
		TenantID: "t1", RouteID: "r1", CanonicalURL: base.CanonicalURL,
		PublicationGeneration: 4, PublisherGeneration: 9, MaxAge: time.Hour, Now: now,
	})
	if filtered.ClientAuthorization != "OBSERVED" {
		t.Fatalf("publisher generation filter hid OAuth authorization evidence: %+v", filtered)
	}
}

func TestAdmittedPublicationGenerationSurvivesHeldExchangeCompletion(t *testing.T) {
	db := backupTestDB(t, t.TempDir())
	mgr, err := newAuthzManager(db)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{db: db, authz: mgr, mcpHost: "relay.example", mcpPort: 443}
	if _, err := db.SQL().Exec(`INSERT INTO mcp_publications(route_id,tenant_id,owner_key_id,external_host,profile,pub_name,created_at,updated_at,verified_at,desired_enabled,state_generation) VALUES('r_hold','t1','key1','relay.example','managed','pub','now','now','now',1,1)`); err != nil {
		t.Fatal(err)
	}
	var admittedPublicationGeneration int64
	if err := db.SQL().QueryRow(`SELECT state_generation FROM mcp_publications WHERE tenant_id='t1' AND route_id='r_hold'`).Scan(&admittedPublicationGeneration); err != nil {
		t.Fatal(err)
	}
	requestID := json.RawMessage(`"call-17"`)
	fingerprint := jsonRPCIDFingerprint(requestID)
	admittedAt := time.Now().UTC()
	w := &statusCaptureWriter{ResponseWriter: httptest.NewRecorder(), capturePreview: true, requestFingerprint: fingerprint, requestClassified: true}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"call-17","result":{"tools":[{"name":"t","inputSchema":{"type":"object"}}]}}`))
	w.setExchangeIdentity("exchange-opaque", 7)
	w.observation = func(exchangeID string, publisherGeneration uint64, complete bool) {
		srv.recordManagedMCPObservationOutcome(&routeTarget{TenantID: "t1", RouteID: "r_hold", LeaseID: "lse-held"}, mcpObservationOutcome{
			clientID: "cli_verified", credentialKind: "agent", method: "tools/list", protoVersion: "2026-11",
			exchangeID: exchangeID, publisherGeneration: publisherGeneration,
			publicationGeneration: admittedPublicationGeneration, admittedAt: admittedAt,
			publicationIdentityAvailable: true, complete: complete, requestFingerprint: w.requestFingerprint,
			requestClassified: w.requestClassified, responseCommitted: w.responseCommitted,
			previewTruncated: w.previewTruncated, incremental: w.responseEvidence(complete),
			statusCode: w.status, contentType: w.Header().Get("Content-Type"), respPreview: w.preview.Bytes(),
		})
	}
	allowCompletion := make(chan struct{})
	completed := make(chan struct{})
	go func() { <-allowCompletion; w.exchangeFinished(true); close(completed) }()
	// The exchange remains in flight while publication N is replaced by N+1.
	if _, err := db.SQL().Exec(`UPDATE mcp_publications SET state_generation=2 WHERE tenant_id='t1' AND route_id='r_hold'`); err != nil {
		t.Fatal(err)
	}
	close(allowCompletion)
	<-completed
	obs, err := mgr.Store().ListHostObservations("t1", "r_hold", 10)
	if err != nil || len(obs) != 1 {
		t.Fatalf("observations=%+v err=%v", obs, err)
	}
	if obs[0].PublicationGeneration != 1 || obs[0].PublisherGeneration != 7 || obs[0].ExchangeID != "exchange-opaque" {
		t.Fatalf("completion was attributed to current rather than admitted identity: %+v", obs[0])
	}
	summary := authz.SummarizeHostObservationsFiltered(true, true, obs, authz.HostObservationFilter{
		TenantID: "t1", RouteID: "r_hold", CanonicalURL: routeURLFor(srv.mcpHost, srv.mcpPort, "r_hold"),
		PublicationGeneration: 2, PublisherGeneration: 8, MaxAge: time.Hour, Now: time.Now().UTC(),
	})
	if summary.ClientMCPObserved != "UNKNOWN" {
		t.Fatalf("old held exchange advanced N+1 readiness: %+v", summary)
	}
}

// TestRelayObservationsSeparateTransportFromJSONRPCAndEnforceRetention verifies P1:
//  1. peekMCPMethodName trusts the JSON-RPC body, never a spoofed MCP-Method header.
//  2. HTTP 200 with a JSON-RPC error on events/subscribe records TransportStatus="ok",
//     ResultCategory="error", and NEVER records StageEventsSubscriptionObserved.
//  3. server/discover without events capability does NOT record StageEventsDiscoveryObserved.
//  4. Valid events/subscribe JSON-RPC result with subscriptionId DOES record StageEventsSubscriptionObserved.
//  5. Per-route retention bounds mcp_host_observations to MaxHostObservationsPerRoute.
func TestRelayObservationsSeparateTransportFromJSONRPCAndEnforceRetention(t *testing.T) {
	// 1. Spoofed MCP-Method header must not override JSON-RPC body method.
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	req := httptest.NewRequest(http.MethodPost, "https://relay.example/r/r1/mcp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MCP-Method", "events/subscribe")
	if got := peekMCPMethodName(req); got != "tools/list" {
		t.Fatalf("peekMCPMethodName=%q, want tools/list (must not trust spoofed MCP-Method header)", got)
	}

	// 2. Relay observation recording with real SQLite store.
	db := backupTestDB(t, t.TempDir())
	mgr, err := newAuthzManager(db)
	if err != nil {
		t.Fatalf("newAuthzManager: %v", err)
	}
	srv := &Server{
		db:      db,
		authz:   mgr,
		mcpHost: "relay.example",
		mcpPort: 443,
	}
	target := &routeTarget{TenantID: "t1", RouteID: "r1"}

	// HTTP 200 containing JSON-RPC error on events/subscribe -> MUST NOT record subscription success!
	rpcErrBody := []byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}`)
	srv.recordManagedMCPObservation(target, "cli_1", "events/subscribe", "2026-07-28", false, http.StatusOK, "application/json", rpcErrBody)

	obs, err := mgr.Store().ListHostObservations("t1", "r1", 50)
	if err != nil {
		t.Fatalf("ListHostObservations: %v", err)
	}
	for _, o := range obs {
		if o.Stage == authz.StageEventsSubscriptionObserved {
			t.Fatalf("HTTP 200 JSON-RPC error wrongly recorded EVENTS_SUBSCRIPTION_OBSERVED: %+v", o)
		}
		if o.TransportStatus != "ok" || o.ResultCategory != "error" {
			t.Fatalf("expected transport_status=ok, result_category=error, got %+v", o)
		}
	}

	// server/discover WITHOUT events capability -> MUST NOT record EVENTS_DISCOVERY_OBSERVED.
	noEvDiscover := []byte(`{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2026-07-28","capabilities":{"tools":{}}}}`)
	srv.recordManagedMCPObservation(target, "cli_1", "server/discover", "2026-07-28", false, http.StatusOK, "application/json", noEvDiscover)
	obs, _ = mgr.Store().ListHostObservations("t1", "r1", 50)
	for _, o := range obs {
		if o.Stage == authz.StageEventsDiscoveryObserved {
			t.Fatalf("server/discover without events capability wrongly recorded EVENTS_DISCOVERY_OBSERVED: %+v", o)
		}
	}

	// Valid events/subscribe JSON-RPC result with subscriptionId -> MUST record EVENTS_SUBSCRIPTION_OBSERVED.
	okSub := []byte(`{"jsonrpc":"2.0","id":3,"result":{"subscriptionId":"sub_valid_1"}}`)
	srv.recordManagedMCPObservation(target, "cli_1", "events/subscribe", "2026-07-28", false, http.StatusOK, "application/json", okSub)
	obs, _ = mgr.Store().ListHostObservations("t1", "r1", 50)
	foundSub := false
	for _, o := range obs {
		if o.Stage == authz.StageEventsSubscriptionObserved && o.ResultCategory == "ok" && o.TransportStatus == "ok" {
			foundSub = true
		}
	}
	if !foundSub {
		t.Fatalf("valid events/subscribe result did not record EVENTS_SUBSCRIPTION_OBSERVED: %+v", obs)
	}

	// 3. Bounded per-route retention: inserting > MaxHostObservationsPerRoute keeps count capped.
	for i := 0; i < authz.MaxHostObservationsPerRoute+30; i++ {
		_ = mgr.Store().RecordHostObservation(authz.HostObservation{
			TenantID: "t1", RouteID: "r_cap", CanonicalURL: "https://relay.example/r/r_cap/mcp",
			Stage: authz.StageClientMCPObserved, TransportStatus: "ok", ResultCategory: "ok",
		})
	}
	var count int
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM mcp_host_observations WHERE tenant_id='t1' AND route_id='r_cap'`).Scan(&count); err != nil {
		t.Fatalf("count observations: %v", err)
	}
	if count > authz.MaxHostObservationsPerRoute {
		t.Fatalf("host observations not bounded: count=%d, max=%d", count, authz.MaxHostObservationsPerRoute)
	}
}
