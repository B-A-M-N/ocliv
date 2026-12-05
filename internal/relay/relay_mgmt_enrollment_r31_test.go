package relay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"time"

	"fmt"
	"github.com/B-A-M-N/ocliv/internal/agent"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/B-A-M-N/ocliv/internal/authz"
)

func TestR31EnrollmentBodyStrictDecoding(t *testing.T) {
	for _, tc := range []struct {
		body string
		ok   bool
	}{
		{"", true}, {"  ", true}, {"{}", true}, {`{"ttl_seconds":60}`, true},
		{`null`, false}, {`[]`, false}, {`{"ttl_seconds":60,"ttl_seconds":61}`, false}, {`{"ttl_seconds":60,"TTL_SECONDS":61}`, false},
		{`{"unknown":1}`, false}, {`{} {}`, false}, {`{"ttl_seconds":`, false}, {strings.Repeat(" ", 4097), false},
	} {
		var req struct {
			TTL int `json:"ttl_seconds"`
		}
		err := decodeBoundedJSONStrictLimit(strings.NewReader(tc.body), &req, 4096, true)
		if (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.body, err)
		}
	}
}

func TestR31EnrollmentErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
	}{
		{authz.ErrInvalidInput, http.StatusBadRequest}, {authz.ErrAuthorityRevoked, http.StatusForbidden},
		{authz.ErrPublicationNotFound, http.StatusNotFound}, {authz.ErrEnrollmentNotFound, http.StatusNotFound},
		{authz.ErrEnrollmentRevoked, http.StatusConflict}, {authz.ErrEnrollmentConsumed, http.StatusConflict}, {authz.ErrFederatedPolicyRequired, http.StatusConflict}, {authz.ErrAuthorityConflict, http.StatusConflict},
		{authz.ErrEnrollmentQuota, http.StatusTooManyRequests}, {fmt.Errorf("%w: private database detail", authz.ErrStoreFault), http.StatusInternalServerError},
	} {
		w := httptest.NewRecorder()
		writeEnrollmentError(w, tc.err)
		if w.Code != tc.status || strings.Contains(w.Body.String(), "private database detail") {
			t.Fatalf("%v: %d %s", tc.err, w.Code, w.Body.String())
		}
	}
}

func TestR31SignedEnrollmentManagementRejectsMalformedWithoutMutation(t *testing.T) {
	f := newAgentCredMgmtFixture(t)
	post := func(suffix string, body []byte) *httptest.ResponseRecorder {
		path := fmt.Sprintf("/v1/agent/mcp-routes/%s/authz/enrollments%s", f.routeID, suffix)
		now := time.Now().UTC()
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			t.Fatal(err)
		}
		nonce := base64.StdEncoding.EncodeToString(b[:])
		digest := agent.MgmtBodySHA256(body)
		sig := ed25519.Sign(f.priv, agent.MgmtMessageV2(f.keyID, http.MethodPost, path, now, nonce, digest))
		r := httptest.NewRequest(http.MethodPost, "https://mgmt.example.org"+path, bytes.NewReader(body))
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
	valid := post("", []byte(`{"ttl_seconds":60}`))
	if valid.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", valid.Code, valid.Body.String())
	}
	var issued struct {
		ID string `json:"enrollment_id"`
	}
	if err := json.Unmarshal(valid.Body.Bytes(), &issued); err != nil || issued.ID == "" {
		t.Fatalf("response: %v %s", err, valid.Body.String())
	}
	for _, suffix := range []string{"", "/" + issued.ID + "/reauthorize"} {
		for _, body := range []string{`null`, `[]`, `{"ttl_seconds":60,"TTL_SECONDS":61}`, `{"unknown":1}`, `{} {}`, `{"ttl_seconds":9223372036854775807}`, strings.Repeat(" ", 17000)} {
			rec := post(suffix, []byte(body))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s %q: %d %s", suffix, body, rec.Code, rec.Body.String())
			}
		}
	}
	var count int
	if err := f.db.SQL().QueryRow(`SELECT COUNT(*) FROM authz_enrollments WHERE state='open'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("rejected requests changed enrollment: %d %v", count, err)
	}
	replacement := post("/"+issued.ID+"/reauthorize", []byte(`{}`))
	if replacement.Code != http.StatusCreated {
		t.Fatalf("replace: %d %s", replacement.Code, replacement.Body.String())
	}
}
