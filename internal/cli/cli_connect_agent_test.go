package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/identity"
)

// TestConnectAgentCreateCLIQualification drives the REAL user command
// (`ocliv connect agent create SERVICE --label LABEL`) end to end against a
// stubbed signed relay management surface (regression matrix row:
// "CLI issuance — actual user command succeeds"). It verifies the exit path,
// the request the CLI sends, and that the one-time secret and returned
// endpoint are surfaced to the operator.
func TestConnectAgentCreateCLIQualification(t *testing.T) {
	seedEnrolledProfileForTest(t, "https://relay.example")

	// Seed a published MCP service record so resolveServiceManagementTarget
	// resolves the management identity from the enrolled profile.
	st := config.OpenServiceStore(cfgDirForTest(t))
	if err := st.Put(config.ServiceRecord{
		Name: "tools", Type: "mcp", Auth: "none",
		LocalURL: "http://127.0.0.1:8765", RelayURL: "https://relay.example",
	}); err != nil {
		t.Fatalf("seed service: %v", err)
	}

	const (
		wantAPIKey = "ocliv_ak_cli_test_credential_value_not_real"
		wantURL    = "https://relay.example/r/rt-cli-tools/mcp"
	)
	var gotBody map[string]any
	var gotPath string
	ops := serviceOps{
		mgmtCall: func(_ string, _ *identity.KeyPair, _, method, path string) (int, []byte, error) {
			if method == http.MethodGet && path == "/v1/agent/mcp-routes" {
				return http.StatusOK, []byte(`{"publications":[{"route_id":"rt-cli-tools","pub_name":"tools","profile":"managed-oauth","url":"` + wantURL + `","publication_state":"ACTIVE","desired_enabled":true}]}`), nil
			}
			return http.StatusNotFound, nil, nil
		},
		mgmtCallBody: func(_ string, _ *identity.KeyPair, _, method, path string, reqBody []byte) (int, []byte, error) {
			gotPath = path
			if err := json.Unmarshal(reqBody, &gotBody); err != nil {
				t.Fatalf("CLI sent unparseable body: %v", err)
			}
			return http.StatusCreated, []byte(`{"credential":{"id":"ak_cli1","label":"hermes","route_id":"rt-cli-tools","tenant_id":"t1"},"api_key":"` + wantAPIKey + `","mcp_url":"` + wantURL + `","client_id":"cli_cli1","mcp_client_config":{"mcpServers":{"tools":{"type":"http","url":"` + wantURL + `","headers":{"Authorization":"Bearer ${OCLIV_API_KEY}"}}}}}`), nil
		},
	}

	var out string
	var code int
	out = captureStdout(t, func() {
		code = cmdConnectAgentCreate("tools", []string{"--label", "hermes"}, ops)
	})
	if code != 0 {
		t.Fatalf("connect agent create exit=%d", code)
	}
	if gotPath != "/v1/agent/mcp-routes/rt-cli-tools/authz/agent-credentials" {
		t.Fatalf("CLI posted to %q", gotPath)
	}
	if gotBody["label"] != "hermes" {
		t.Fatalf("CLI sent label %v", gotBody["label"])
	}
	// The one-time key and returned endpoint must appear in the operator
	// output (interactive display path), not be silently swallowed.
	if !strings.Contains(out, wantAPIKey) || !strings.Contains(out, wantURL) {
		t.Fatalf("operator output missing secret or endpoint:\n%s", out)
	}
}

// cfgDirForTest returns the config dir seeded by seedEnrolledProfileForTest.
func cfgDirForTest(t *testing.T) string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(home, ".config", "ocliv")
}

func TestR31AgentLifetimeFlagsBeforeManagement(t *testing.T) {
	seedEnrolledProfileForTest(t, "https://relay.example")
	st := config.OpenServiceStore(cfgDirForTest(t))
	if err := st.Put(config.ServiceRecord{Name: "tools", Type: "mcp", Auth: "none", LocalURL: "http://127.0.0.1:8765", RelayURL: "https://relay.example"}); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"create", "rotate"} {
		for _, tc := range []struct {
			args  []string
			valid bool
		}{
			{nil, true}, {[]string{"--ttl", "0"}, false}, {[]string{"--ttl", "-1"}, false}, {[]string{"--ttl", "59"}, false}, {[]string{"--ttl", "60"}, true}, {[]string{"--ttl", "31536000"}, true}, {[]string{"--ttl", "31536001"}, false}, {[]string{"--days", "1"}, true}, {[]string{"--days", "365"}, true}, {[]string{"--days", "366"}, false}, {[]string{"--ttl", "0", "--days", "1"}, false}, {[]string{"--bogus"}, false},
		} {
			calls := 0
			ops := serviceOps{mgmtCall: func(_ string, _ *identity.KeyPair, _, method, path string) (int, []byte, error) {
				calls++
				return http.StatusOK, []byte(`{"publications":[{"route_id":"r","pub_name":"tools","profile":"managed-oauth","url":"https://relay.example/r/r/mcp","publication_state":"ACTIVE","desired_enabled":true}]}`), nil
			}, mgmtCallBody: func(_ string, _ *identity.KeyPair, _, method, path string, body []byte) (int, []byte, error) {
				calls++
				return http.StatusCreated, []byte(`{"credential":{"id":"cred"},"api_key":"test-key","mcp_url":"https://example.com/mcp"}`), nil
			}}
			var code int
			_ = captureStdout(t, func() {
				if command == "create" {
					code = cmdConnectAgentCreate("tools", tc.args, ops)
				} else {
					code = cmdConnectAgentRotate("tools", "cred", tc.args, ops)
				}
			})
			if tc.valid && (code != 0 || calls == 0) {
				t.Fatalf("%s %v: code=%d calls=%d", command, tc.args, code, calls)
			}
			if !tc.valid && (code == 0 || calls != 0) {
				t.Fatalf("%s %v: code=%d calls=%d", command, tc.args, code, calls)
			}
		}
	}
}

func TestR31AgentStatusPreservedInCLIJSON(t *testing.T) {
	seedEnrolledProfileForTest(t, "https://relay.example")
	st := config.OpenServiceStore(cfgDirForTest(t))
	if err := st.Put(config.ServiceRecord{Name: "tools", Type: "mcp", Auth: "none", LocalURL: "http://127.0.0.1:8765", RelayURL: "https://relay.example"}); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"active", "expired", "revoked", "identity_revoked", "policy_denied", "unknown", ""} {
		ops := serviceOps{mgmtCall: func(_ string, _ *identity.KeyPair, _, method, path string) (int, []byte, error) {
			if path == "/v1/agent/mcp-routes" {
				return http.StatusOK, []byte(`{"publications":[{"route_id":"r","pub_name":"tools","profile":"managed-oauth","url":"https://relay.example/r/r/mcp","publication_state":"ACTIVE","desired_enabled":true}]}`), nil
			}
			if strings.HasSuffix(path, "/agent-credentials") {
				return http.StatusOK, []byte(`{"agent_credentials":[{"id":"cred","expires_at":"2099-01-01T00:00:00Z"}],"effective_status":{"cred":"` + status + `"}}`), nil
			}
			return http.StatusOK, []byte(`{"credential":{"id":"cred","expires_at":"2099-01-01T00:00:00Z"},"effective_status":"` + status + `"}`), nil
		}}
		want := status
		if want == "" {
			want = "unknown"
		}
		var code int
		raw := captureStdout(t, func() { code = cmdConnectAgentList("tools", []string{"--json"}, ops) })
		var list []AgentCredentialView
		if err := json.Unmarshal([]byte(raw), &list); code != 0 || err != nil || len(list) != 1 || list[0].EffectiveStatus != want {
			t.Fatalf("list %q: exit=%d body=%s err=%v", status, code, raw, err)
		}
		raw = captureStdout(t, func() { code = cmdConnectAgentStatus("tools", "cred", []string{"--json"}, ops) })
		var one struct {
			Effective string `json:"effective_status"`
		}
		if err := json.Unmarshal([]byte(raw), &one); code != 0 || err != nil || one.Effective != want {
			t.Fatalf("status %q: exit=%d body=%s err=%v", status, code, raw, err)
		}
	}
}
