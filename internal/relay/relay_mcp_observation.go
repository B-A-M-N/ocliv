package relay

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
)

const maxObservationPreviewBytes = 16384

type statusCaptureWriter struct {
	http.ResponseWriter
	status             int
	wrote              bool
	responseCommitted  bool
	capturePreview     bool
	preview            bytes.Buffer
	observation        func(string, uint64, bool)
	identityMu         sync.Mutex
	exchangeID         string
	publisherGen       uint64
	finishOnce         sync.Once
	previewTruncated   bool
	requestFingerprint string
	requestClassified  bool
	method             string
	sseObserver        *mcpSSEObserver
	requestCapture     *mcpRequestCapture
}

func (w *statusCaptureWriter) setExchangeIdentity(exchangeID string, publisherGeneration uint64) {
	w.identityMu.Lock()
	w.exchangeID, w.publisherGen = exchangeID, publisherGeneration
	w.identityMu.Unlock()
}

// exchangeFinished is called only after the HTTP exchange's terminal
// protocol outcome is known. Incomplete delivery cannot count as success.
func (w *statusCaptureWriter) exchangeFinished(complete bool) {
	w.finishOnce.Do(func() {
		if w.sseObserver != nil {
			w.sseObserver.finish(complete)
		}
		w.identityMu.Lock()
		id, generation := w.exchangeID, w.publisherGen
		w.identityMu.Unlock()
		if w.observation != nil {
			w.observation(id, generation, complete)
		}
	})
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status = code
		w.wrote = true
	}
	w.responseCommitted = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.status = http.StatusOK
		w.wrote = true
	}
	w.responseCommitted = true
	w.ensureSSEObserver()
	if w.sseObserver != nil {
		w.sseObserver.write(p)
	} else if w.capturePreview && w.preview.Len() < maxObservationPreviewBytes {
		rem := maxObservationPreviewBytes - w.preview.Len()
		if len(p) <= rem {
			_, _ = w.preview.Write(p)
		} else {
			_, _ = w.preview.Write(p[:rem])
			w.previewTruncated = true
		}
	} else if w.capturePreview && len(p) > 0 {
		w.previewTruncated = true
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusCaptureWriter) Flush() {
	_ = w.FlushError()
}

func (w *statusCaptureWriter) FlushError() error {
	if !w.wrote {
		w.status, w.wrote = http.StatusOK, true
	}
	w.responseCommitted = true
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *statusCaptureWriter) ensureSSEObserver() {
	if w.sseObserver == nil && strings.Contains(strings.ToLower(w.Header().Get("Content-Type")), "text/event-stream") {
		request := w.requestMetadata()
		w.sseObserver = &mcpSSEObserver{expectedID: request.fingerprint, method: request.method}
	}
}

func (w *statusCaptureWriter) requestMetadata() mcpRequestObservation {
	if w.requestCapture != nil {
		if snapshot := w.requestCapture.result.Load(); snapshot != nil {
			return *snapshot
		}
		return mcpRequestObservation{}
	}
	return mcpRequestObservation{method: w.method, fingerprint: w.requestFingerprint, classified: w.requestClassified}
}

func (w *statusCaptureWriter) responseEvidence(complete bool) *mcpResponseEvidence {
	if w.sseObserver == nil {
		return nil
	}
	return w.sseObserver.evidence(complete)
}

type mcpResponseEvidence struct {
	correlated           bool
	validated            bool
	rpcError             bool
	applicationSucceeded bool
	eventsCapable        bool
	eventsList           bool
	eventsSubscription   bool
}

// mcpSSEObserver parses complete SSE event boundaries incrementally. It holds
// at most one bounded line and one bounded event payload; unrelated events are
// discarded immediately, and only correlation/validation metadata survives.
type mcpSSEObserver struct {
	expectedID    string
	method        string
	line          []byte
	eventData     []byte
	lineOverflow  bool
	eventOverflow bool
	skipLF        bool
	matches       int
	invalid       bool
	result        mcpResponseEvidence
	finished      bool
}

func (o *mcpSSEObserver) write(p []byte) {
	const maxEventBytes = 16 * 1024
	for _, b := range p {
		if o.skipLF {
			o.skipLF = false
			if b == '\n' {
				continue
			}
		}
		if b == '\r' || b == '\n' {
			o.endLine(maxEventBytes)
			if b == '\r' {
				o.skipLF = true
			}
			continue
		}
		if len(o.line) < maxEventBytes {
			o.line = append(o.line, b)
		} else {
			o.lineOverflow = true
		}
	}
}

func (o *mcpSSEObserver) endLine(maxEventBytes int) {
	if o.lineOverflow {
		o.eventOverflow = true
	}
	if len(o.line) == 0 {
		if o.eventOverflow {
			o.invalid = true
		}
		if len(o.eventData) > 0 && !o.eventOverflow {
			res, rpcErr, correlated, valid, appOK := parseMCPJSONRPCResult("application/json", o.eventData, o.expectedID, o.method)
			if correlated {
				o.matches++
				if o.matches == 1 {
					o.result = mcpResponseEvidence{correlated: true, validated: valid, rpcError: rpcErr, applicationSucceeded: appOK}
					o.result.eventsCapable = mcpResultAdvertisesEvents(res)
					if events, ok := res["events"].([]any); ok {
						o.result.eventsList = events != nil
					}
					if sub, ok := res["subscriptionId"].(string); ok {
						o.result.eventsSubscription = strings.TrimSpace(sub) != ""
					}
				}
			}
		}
		o.line = o.line[:0]
		o.eventData = o.eventData[:0]
		o.lineOverflow, o.eventOverflow = false, false
		return
	}
	if bytes.HasPrefix(o.line, []byte("data:")) {
		value := bytes.TrimSpace(bytes.TrimPrefix(o.line, []byte("data:")))
		if len(o.eventData)+len(value)+1 <= maxEventBytes {
			if len(o.eventData) > 0 {
				o.eventData = append(o.eventData, '\n')
			}
			o.eventData = append(o.eventData, value...)
		} else {
			o.eventOverflow = true
		}
	}
	o.line = o.line[:0]
	o.lineOverflow = false
}

func (o *mcpSSEObserver) finish(complete bool) {
	if len(o.line) > 0 || len(o.eventData) > 0 || o.lineOverflow || o.eventOverflow {
		o.invalid = true
	}
	o.finished = complete
}

func (o *mcpSSEObserver) evidence(complete bool) *mcpResponseEvidence {
	if !complete || !o.finished || o.invalid || o.matches != 1 {
		return &mcpResponseEvidence{}
	}
	result := o.result
	return &result
}

func (w *statusCaptureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

type mcpRequestObservation struct {
	method      string
	fingerprint string
	classified  bool
}

const maxMCPRequestObservationBytes = 4096

// mcpRequestCapture watches only bytes that the admitted upload already reads.
// Early responses may race the upload; only a complete request is published.
type mcpRequestCapture struct {
	io.ReadCloser
	result   atomic.Pointer[mcpRequestObservation]
	buf      []byte
	overflow bool
}

func observeMCPRequest(r *http.Request) *mcpRequestCapture {
	if r.Method != http.MethodPost || r.Body == nil ||
		!strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		return nil
	}
	capture := &mcpRequestCapture{ReadCloser: r.Body}
	r.Body = capture
	return capture
}

func (c *mcpRequestCapture) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if !c.overflow && c.result.Load() == nil {
		if n > maxMCPRequestObservationBytes-len(c.buf) {
			c.overflow = true
		} else {
			c.buf = append(c.buf, p[:n]...)
		}
		if err == io.EOF && !c.overflow {
			meta := classifyMCPRequest(c.buf)
			c.result.Store(&meta)
		}
		if err != nil || c.overflow {
			clear(c.buf)
			c.buf = nil
		}
	}
	return n, err
}

func classifyMCPRequest(buf []byte) mcpRequestObservation {
	var env struct {
		JSONRPC string          `json:"jsonrpc"`
		Method  string          `json:"method"`
		ID      json.RawMessage `json:"id"`
	}
	if json.Unmarshal(buf, &env) == nil && env.JSONRPC == "2.0" && strings.TrimSpace(env.Method) != "" {
		fingerprint := jsonRPCIDFingerprint(env.ID)
		return mcpRequestObservation{method: strings.TrimSpace(env.Method), fingerprint: fingerprint, classified: fingerprint != ""}
	}
	return mcpRequestObservation{}
}

func jsonRPCIDFingerprint(id json.RawMessage) string {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var canonical []byte
	if trimmed[0] == '"' {
		var value string
		if json.Unmarshal(trimmed, &value) != nil {
			return ""
		}
		canonical, _ = json.Marshal(value)
	} else {
		// Preserve numeric lexical precision: decoding through interface{} would
		// round large JSON numbers through float64 and alias distinct IDs.
		if trimmed[0] < '0' || trimmed[0] > '9' {
			if trimmed[0] != '-' {
				return ""
			}
		}
		var value json.Number
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if dec.Decode(&value) != nil || value == "" {
			return ""
		}
		canonical = []byte(value.String())
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// peekMCPRequestObservation reads a bounded JSON-RPC envelope and restores
// the body verbatim. It retains only the method and a one-way request-ID
// fingerprint; parameters and secrets are never retained.
func peekMCPRequestObservation(r *http.Request) mcpRequestObservation {
	if r.Method == http.MethodPost && r.Body != nil &&
		strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		orig := r.Body
		buf, err := io.ReadAll(io.LimitReader(orig, maxMCPRequestObservationBytes+1))
		r.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(buf), orig),
			Closer: orig,
		}
		if err == nil && len(buf) <= maxMCPRequestObservationBytes {
			return classifyMCPRequest(buf)
		}
		return mcpRequestObservation{}
	}
	return mcpRequestObservation{}
}

// peekMCPMethodName is retained for callers that only need operation
// classification. Evidence recording uses the complete bounded envelope.
func peekMCPMethodName(r *http.Request) string { return peekMCPRequestObservation(r).method }

// parseMCPJSONRPCResult inspects a bounded JSON or SSE response preview to
// distinguish transport-level HTTP 200 from an actual JSON-RPC result vs error.
// No raw response payloads are ever persisted.
func parseMCPJSONRPCResult(contentType string, raw []byte, expectedID string, method string) (resultObj map[string]any, hasRPCError bool, correlated bool, validated bool, applicationSucceeded bool) {
	trimmed := bytes.TrimSpace(raw)
	leading := bytes.TrimLeft(raw, " \t\r\n")
	if len(trimmed) == 0 || expectedID == "" {
		return nil, false, false, false, false
	}
	decodeEnv := func(b []byte) (map[string]any, bool, bool, bool, bool) {
		var env map[string]json.RawMessage
		if json.Unmarshal(b, &env) != nil || env == nil {
			return nil, false, false, false, false
		}
		var version string
		if json.Unmarshal(env["jsonrpc"], &version) != nil || version != "2.0" {
			return nil, false, false, false, false
		}
		idRaw, ok := env["id"]
		if !ok || jsonRPCIDFingerprint(idRaw) == "" {
			return nil, false, false, false, false
		}
		if jsonRPCIDFingerprint(idRaw) != expectedID {
			return nil, false, false, false, false
		}
		resultRaw, hasResult := env["result"]
		errorRaw, hasError := env["error"]
		if hasResult == hasError { // JSON-RPC responses require exactly one.
			return nil, false, true, false, false
		}
		if hasError {
			if bytes.Equal(bytes.TrimSpace(errorRaw), []byte("null")) {
				return nil, false, true, false, false
			}
			var rpcErr map[string]json.RawMessage
			if json.Unmarshal(errorRaw, &rpcErr) != nil || rpcErr == nil {
				return nil, false, true, false, false
			}
			return nil, true, true, true, false
		}
		var res map[string]any
		if json.Unmarshal(resultRaw, &res) != nil || res == nil {
			return nil, false, true, false, false
		}
		valid := false
		switch method {
		case "initialize":
			pv, _ := res["protocolVersion"].(string)
			info, _ := res["serverInfo"].(map[string]any)
			name, _ := info["name"].(string)
			version, _ := info["version"].(string)
			_, caps := res["capabilities"].(map[string]any)
			valid = pv != "" && name != "" && version != "" && caps
		case "server/discover":
			pv, _ := res["protocolVersion"].(string)
			_, caps := res["capabilities"].(map[string]any)
			valid = pv != "" && caps
		case "tools/list":
			tools, ok := res["tools"].([]any)
			valid = ok
			for _, item := range tools {
				tool, _ := item.(map[string]any)
				name, _ := tool["name"].(string)
				schema, _ := tool["inputSchema"].(map[string]any)
				schemaType, _ := schema["type"].(string)
				if name == "" || schemaType != "object" {
					valid = false
					break
				}
			}
		case "tools/call":
			_, content := res["content"].([]any)
			isError, hasErr := res["isError"].(bool)
			_, errorFieldPresent := res["isError"]
			valid = content && (!errorFieldPresent || hasErr)
			return res, false, true, valid, valid && !isError
		case "events/list":
			_, valid = res["events"].([]any)
		case "events/subscribe":
			subscription, _ := res["subscriptionId"].(string)
			valid = subscription != ""
		default:
			valid = true
		}
		return res, false, true, valid, valid
	}
	if strings.Contains(strings.ToLower(contentType), "text/event-stream") || bytes.HasPrefix(leading, []byte("event:")) || bytes.HasPrefix(leading, []byte("data:")) {
		// Only complete SSE events count. A trailing block without its blank-line
		// terminator is incomplete even if its data happens to contain JSON.
		normalized := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
		normalized = bytes.ReplaceAll(normalized, []byte("\r"), []byte("\n"))
		if !bytes.HasSuffix(normalized, []byte("\n\n")) {
			return nil, false, false, false, false
		}
		blocks := bytes.Split(normalized, []byte("\n\n"))
		var matched map[string]any
		var outcomeErr, outcomeValid, outcomeApp bool
		matches := 0
		for _, block := range blocks {
			var dataLines [][]byte
			for _, line := range bytes.Split(block, []byte("\n")) {
				if bytes.HasPrefix(line, []byte("data:")) {
					dataLines = append(dataLines, bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:"))))
				}
			}
			if len(dataLines) == 0 {
				continue
			}
			payload := bytes.Join(dataLines, []byte("\n"))
			res, isErr, corr, valid, appOK := decodeEnv(payload)
			if corr {
				matches++
				matched, outcomeErr, outcomeValid, outcomeApp = res, isErr, valid, appOK
			}
		}
		if matches != 1 {
			return nil, false, false, false, false
		}
		return matched, outcomeErr, true, outcomeValid, outcomeApp
	}
	return decodeEnv(trimmed)
}

func mcpResultAdvertisesEvents(res map[string]any) bool {
	if len(res) == 0 {
		return false
	}
	caps, ok := res["capabilities"].(map[string]any)
	if !ok || len(caps) == 0 {
		return false
	}
	if ev, ok := caps["events"]; ok && ev != nil {
		if b, isBool := ev.(bool); isBool {
			return b
		}
		return true
	}
	if exp, ok := caps["experimental"].(map[string]any); ok {
		if ev, ok := exp["events"]; ok && ev != nil {
			if b, isBool := ev.(bool); isBool {
				return b
			}
			return true
		}
	}
	return false
}

// recordManagedMCPObservation records privacy-safe external host observations
// for authorized managed MCP requests without storing any payloads or tokens
// (OCL-009). Transport status is recorded separately from validated JSON-RPC
// protocol outcomes so HTTP 200 JSON-RPC errors are never reported as success
// (OCL-CLOSE-003). Every record names the attempted MCP operation kind, so
// lifecycle projection can require a proven tools/call — not merely an HTTP
// 200 — before reporting "Operational".
type mcpObservationOutcome struct {
	clientID, credentialKind, method, protoVersion, exchangeID string
	publisherGeneration                                        uint64
	publicationGeneration                                      int64
	admittedAt                                                 time.Time
	publicationIdentityAvailable, complete                     bool
	requestFingerprint                                         string
	requestClassified, responseCommitted, previewTruncated     bool
	incremental                                                *mcpResponseEvidence
	isSynth                                                    bool
	statusCode                                                 int
	contentType                                                string
	respPreview                                                []byte
}

func (s *Server) recordManagedMCPObservationOutcome(t *routeTarget, outcome mcpObservationOutcome) {
	if s.authz == nil || t == nil || t.RouteID == "" {
		return
	}
	transportStatus := "ok"
	resultCat := "ok"
	if !outcome.complete || !outcome.responseCommitted {
		transportStatus = "error"
		resultCat = "error"
	}
	if outcome.statusCode < 200 {
		transportStatus, resultCat = "error", "error"
	} else if outcome.statusCode == http.StatusUnauthorized || outcome.statusCode == http.StatusForbidden || outcome.statusCode == http.StatusTooManyRequests {
		resultCat = "denied"
	} else if outcome.statusCode >= 400 {
		resultCat = "error"
	}
	var (
		rpcRes     map[string]any
		rpcErr     bool
		correlated bool
		rpcValid   bool
		appOK      bool
	)
	if transportStatus == "ok" && outcome.incremental != nil {
		correlated, rpcValid, rpcErr, appOK = outcome.incremental.correlated, outcome.incremental.validated, outcome.incremental.rpcError, outcome.incremental.applicationSucceeded
	} else if transportStatus == "ok" && outcome.method != "" && len(outcome.respPreview) > 0 && !outcome.previewTruncated && outcome.responseCommitted {
		rpcRes, rpcErr, correlated, rpcValid, appOK = parseMCPJSONRPCResult(outcome.contentType, outcome.respPreview, outcome.requestFingerprint, outcome.method)
	}
	if rpcErr || (rpcValid && !appOK) {
		resultCat = "error"
	}
	// A malformed, empty, or non-JSON-RPC HTTP 200 response is a protocol
	// failure, not an operational success: result stays "error" unless a
	// valid JSON-RPC envelope proved otherwise.
	if transportStatus == "ok" && outcome.method != "" && (!rpcValid || !correlated) && resultCat == "ok" {
		resultCat = "error"
	}
	if outcome.method == "" || outcome.requestFingerprint == "" || !outcome.requestClassified {
		if resultCat == "ok" {
			resultCat = "unverified"
		}
	}
	if !outcome.publicationIdentityAvailable && resultCat == "ok" {
		resultCat = "unverified"
	}
	clientKind := "generic"
	if outcome.isSynth || outcome.clientID == authz.DiagnosticProbeSubject {
		outcome.isSynth = true
		clientKind = "synthetic-probe"
	} else if c, err := s.authz.Store().GetClient(outcome.clientID); err == nil && c != nil {
		clientKind = authz.ClassifyClientKind(c.RedirectURIs, false)
	}
	obs := authz.HostObservation{
		TenantID:              t.TenantID,
		RouteID:               t.RouteID,
		CanonicalURL:          routeURLFor(s.mcpHost, s.mcpPort, t.RouteID),
		ClientID:              outcome.clientID,
		ClientKind:            clientKind,
		ProtocolVersion:       outcome.protoVersion,
		PublicationGeneration: outcome.publicationGeneration,
		PublisherGeneration:   outcome.publisherGeneration,
		PublisherLeaseID:      t.LeaseID,
		ExchangeID:            outcome.exchangeID,
		CredentialKind:        outcome.credentialKind,
		AdmittedAt:            outcome.admittedAt,
		RequestFingerprint:    outcome.requestFingerprint,
		RequestClassified:     outcome.requestClassified,
		ResponseCorrelated:    correlated,
		ResponseCommitted:     outcome.responseCommitted,
		ProtocolValidated:     rpcValid,
		ApplicationSucceeded:  appOK,
		TerminalOutcome:       "complete",
		Stage:                 authz.StageClientMCPObserved,
		MCPOpKind:             authz.ClassifyMCPOpKind(outcome.method),
		TransportStatus:       transportStatus,
		ResultCategory:        resultCat,
		IsSynthetic:           outcome.isSynth,
		ObservedAt:            time.Now().UTC(),
	}
	if !outcome.complete {
		obs.TerminalOutcome = "incomplete"
	}
	if !outcome.publicationIdentityAvailable {
		obs.TerminalOutcome = "admission-identity-unavailable"
	}
	if !outcome.responseCommitted && outcome.complete {
		obs.TerminalOutcome = "no-response"
	}
	_ = s.authz.Store().RecordHostObservation(obs)

	if transportStatus != "ok" || resultCat != "ok" || !rpcValid {
		return
	}
	if outcome.incremental != nil {
		if (outcome.method == "server/discover" || outcome.method == "initialize") && outcome.incremental.eventsCapable {
			obs.Stage = authz.StageEventsDiscoveryObserved
			_ = s.authz.Store().RecordHostObservation(obs)
		}
		if outcome.method == "events/list" && outcome.incremental.eventsList {
			obs.Stage = authz.StageEventsDiscoveryObserved
			_ = s.authz.Store().RecordHostObservation(obs)
		}
		if outcome.method == "events/subscribe" && outcome.incremental.eventsSubscription {
			obs.Stage = authz.StageEventsSubscriptionObserved
			_ = s.authz.Store().RecordHostObservation(obs)
		}
		return
	}
	switch outcome.method {
	case "server/discover", "initialize":
		if mcpResultAdvertisesEvents(rpcRes) {
			obs.Stage = authz.StageEventsDiscoveryObserved
			_ = s.authz.Store().RecordHostObservation(obs)
		}
	case "events/list":
		if _, hasEvents := rpcRes["events"].([]any); hasEvents {
			obs.Stage = authz.StageEventsDiscoveryObserved
			_ = s.authz.Store().RecordHostObservation(obs)
		}
	case "events/subscribe":
		subID, _ := rpcRes["subscriptionId"].(string)
		if strings.TrimSpace(subID) != "" {
			obs.Stage = authz.StageEventsSubscriptionObserved
			_ = s.authz.Store().RecordHostObservation(obs)
		}
	}
}

// recordManagedMCPObservation remains a direct observation helper for focused
// tests and non-exchange callers. Public ingress uses the terminal-outcome
// variant above so incomplete exchanges cannot be mistaken for success.
func (s *Server) recordManagedMCPObservation(t *routeTarget, clientID, method, protoVersion string, isSynth bool, statusCode int, contentType string, respPreview []byte) {
	var publicationGeneration int64
	if t != nil {
		_ = s.db.SQL().QueryRow(`SELECT state_generation FROM mcp_publications WHERE route_id=? AND tenant_id=?`, t.RouteID, t.TenantID).Scan(&publicationGeneration)
	}
	// Direct helper callers are focused unit tests, not public ingress. Supply
	// explicit test identity so these tests exercise protocol projection; the
	// runtime path always uses the immutable admission snapshot above.
	target := t
	if t != nil && t.LeaseID == "" {
		cp := *t
		cp.LeaseID = "test-lease"
		target = &cp
	}
	// This test-facing helper models a correlated request using the response
	// ID. Public ingress never calls it; it supplies the separately observed
	// request fingerprint through the terminal-outcome path.
	var env struct {
		ID json.RawMessage `json:"id"`
	}
	_ = json.Unmarshal(respPreview, &env)
	fingerprint := jsonRPCIDFingerprint(env.ID)
	s.recordManagedMCPObservationOutcome(target, mcpObservationOutcome{
		clientID: clientID, credentialKind: "test", method: method, protoVersion: protoVersion,
		exchangeID: "test-only", publisherGeneration: 1, publicationGeneration: publicationGeneration,
		admittedAt: time.Now().UTC(), publicationIdentityAvailable: true, complete: true,
		requestFingerprint: fingerprint, requestClassified: fingerprint != "",
		responseCommitted: len(respPreview) > 0, isSynth: isSynth, statusCode: statusCode,
		contentType: contentType, respPreview: respPreview,
	})
}
