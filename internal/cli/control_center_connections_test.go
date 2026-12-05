package cli

import (
	"net/http"
	"net/http/httptest"

	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/identity"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestControlCenterPrivateConnectionsUIWired(t *testing.T) {
	htmlBytes, err := os.ReadFile(filepath.Join("ui", "index.html"))
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	jsBytes, err := os.ReadFile(filepath.Join("ui", "app.js"))
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	html := string(htmlBytes)
	js := string(jsBytes)
	for _, id := range []string{"btnCreatePrivateConn", "privateConnLabel", "privateConnUrlBox", "privateConnectionsWrap"} {
		if !strings.Contains(html, id) {
			t.Errorf("index.html missing Private Connections element %q", id)
		}
		if !strings.Contains(js, id) {
			t.Errorf("app.js missing Private Connections binding %q", id)
		}
	}
	for _, ep := range []string{"/connections", "/connections/reauthorize", "/connections/revoke"} {
		if !strings.Contains(js, ep) {
			t.Errorf("app.js missing Control Center API call %q", ep)
		}
	}
}

// The authenticated Control Center must reject malformed input before it can
// issue a default enrollment through the relay.
func TestR31ControlCenterRejectsMalformedConnection(t *testing.T) {
	seedEnrolledProfileForTest(t, "https://relay.example")
	st := config.OpenServiceStore(cfgDirForTest(t))
	if err := st.Put(config.ServiceRecord{Name: "tools", Type: "mcp", Auth: "none", LocalURL: "http://127.0.0.1:8765", RelayURL: "https://relay.example"}); err != nil {
		t.Fatal(err)
	}
	mutations := 0
	ops := serviceOps{mgmtCallBody: func(_ string, _ *identity.KeyPair, _, method, path string, body []byte) (int, []byte, error) {
		mutations++
		return http.StatusCreated, nil, nil
	}}
	kp, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	cc, err := newControlCenterServer("127.0.0.1:43212", "https://relay.example", kp, "key-"+string(kp.ID()), ops)
	if err != nil {
		t.Fatal(err)
	}
	boot := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:43212/auth?token="+cc.bootstrapToken, nil)
	boot.Host = "127.0.0.1:43212"
	bw := httptest.NewRecorder()
	cc.ServeHTTP(bw, boot)
	if bw.Code != http.StatusSeeOther {
		t.Fatalf("bootstrap: %d", bw.Code)
	}
	for _, input := range []string{`{"label":`, `null`, `[]`, `{} {}`} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:43212/api/services/tools/connections", strings.NewReader(input))
		req.Host = "127.0.0.1:43212"
		req.Header.Set("Origin", "http://127.0.0.1:43212")
		req.Header.Set("X-Ocliv-CSRF", cc.csrfToken)
		req.AddCookie(bw.Result().Cookies()[0])
		w := httptest.NewRecorder()
		cc.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest || mutations != 0 {
			t.Fatalf("%s: status %d, mutations %d", input, w.Code, mutations)
		}
	}

}
