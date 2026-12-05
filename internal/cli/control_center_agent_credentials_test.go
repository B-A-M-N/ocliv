package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/identity"
)

// TestControlCenterAgentCredentialIssuanceQualification drives the REAL
// Control Center API routes (`/api/services/{svc}/agent-credentials`) with
// session + CSRF, through the operator-facing issuance and revoke surfaces
// (regression matrix row: "Control Center issuance — actual API route
// succeeds"). The relay management surface is stubbed at the signed-call
// boundary; everything above it (routing, auth, CSRF, audit, pass-through)
// is the real production code path.
func TestControlCenterAgentCredentialIssuanceQualification(t *testing.T) {
	seedEnrolledProfileForTest(t, "https://relay.example")

	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	cfgDir := filepath.Join(home, ".config", "ocliv")
	st := config.OpenServiceStore(cfgDir)
	if err := st.Put(config.ServiceRecord{
		Name: "tools", Type: "mcp", Auth: "none",
		LocalURL: "http://127.0.0.1:8765", RelayURL: "https://relay.example",
	}); err != nil {
		t.Fatalf("seed service: %v", err)
	}

	const (
		wantAPIKey = "ocliv_ak_cc_test_credential_value_not_real"
		wantURL    = "https://relay.example/r/rt-cc-tools/mcp"
	)
	var created bool
	var revokedPath string
	ops := serviceOps{
		mgmtCall: func(_ string, _ *identity.KeyPair, _, method, path string) (int, []byte, error) {
			if method == http.MethodGet && path == "/v1/agent/mcp-routes" {
				return http.StatusOK, []byte(`{"publications":[{"route_id":"rt-cc-tools","pub_name":"tools","profile":"managed-oauth","url":"` + wantURL + `","publication_state":"ACTIVE","desired_enabled":true}]}`), nil
			}
			if method == http.MethodDelete && strings.HasPrefix(path, "/v1/agent/mcp-routes/rt-cc-tools/authz/agent-credentials/") {
				revokedPath = path
				return http.StatusOK, []byte(`{"status":"revoked"}`), nil
			}
			return http.StatusNotFound, nil, nil
		},
		mgmtCallBody: func(_ string, _ *identity.KeyPair, _, method, path string, _ []byte) (int, []byte, error) {
			if method == http.MethodPost && path == "/v1/agent/mcp-routes/rt-cc-tools/authz/agent-credentials" {
				created = true
				return http.StatusCreated, []byte(`{"credential":{"id":"ak_cc1","label":"hermes"},"api_key":"` + wantAPIKey + `","mcp_url":"` + wantURL + `","client_id":"cli_cc1","mcp_client_config":{"mcpServers":{"tools":{"url":"` + wantURL + `"}}}}`), nil
			}
			return http.StatusNotFound, nil, nil
		},
	}

	kp, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	cc, err := newControlCenterServer("127.0.0.1:43211", "https://relay.example", kp, "key-"+string(kp.ID()), ops)
	if err != nil {
		t.Fatalf("newControlCenterServer: %v", err)
	}

	// Bootstrap a session (single-use token -> HttpOnly cookie).
	reqBoot := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:43211/auth?token="+cc.bootstrapToken, nil)
	reqBoot.Host = "127.0.0.1:43211"
	recBoot := httptest.NewRecorder()
	cc.ServeHTTP(recBoot, reqBoot)
	if recBoot.Code != http.StatusSeeOther {
		t.Fatalf("bootstrap = %d", recBoot.Code)
	}
	sessCookie := recBoot.Result().Cookies()[0]
	authed := func(method, path string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1:43211"+path, bytes.NewReader(body))
		req.Host = "127.0.0.1:43211"
		req.Header.Set("Origin", "http://127.0.0.1:43211")
		req.Header.Set("X-Ocliv-CSRF", cc.csrfToken)
		req.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		cc.ServeHTTP(rec, req)
		return rec
	}

	// 1. Issue through the real API route.
	rec := authed(http.MethodPost, "/api/services/tools/agent-credentials", []byte(`{"label":"hermes","ttl_seconds":86400}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("CC issuance = %d (%s)", rec.Code, rec.Body.String())
	}
	if !created {
		t.Fatal("CC issuance must reach the relay management surface")
	}
	var issued struct {
		APIKey string `json:"api_key"`
		MCPURL string `json:"mcp_url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	if issued.APIKey != wantAPIKey || issued.MCPURL != wantURL {
		t.Fatalf("CC pass-through altered the credential response: %+v", issued)
	}
	if strings.Contains(rec.Header().Get("Cache-Control"), "no-store") == false {
		t.Fatalf("secret response must set Cache-Control: no-store, got %q", rec.Header().Get("Cache-Control"))
	}

	// 2. Revoke through the real API route.
	rec = authed(http.MethodPost, "/api/services/tools/agent-credentials/revoke", []byte(`{"credential_id":"ak_cc1"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("CC revoke = %d (%s)", rec.Code, rec.Body.String())
	}
	if revokedPath != "/v1/agent/mcp-routes/rt-cc-tools/authz/agent-credentials/ak_cc1" {
		t.Fatalf("CC revoke DELETE path = %q", revokedPath)
	}
}
