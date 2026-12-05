package authz

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCSPFormActionOrigin(t *testing.T) {
	valid := []struct {
		uri  string
		want string
	}{
		{"https://chatgpt.com/connector_platform_oauth_redirect", "https://chatgpt.com"},
		{"https://alt-client.example.org:8443/oauth/callback?foo=bar", "https://alt-client.example.org:8443"},
		{"https://Client.Example.ORG:443/cb", "https://client.example.org"},
		{"http://127.0.0.1:43210/callback", "http://127.0.0.1:43210"},
		{"http://localhost:8080/cb", "http://localhost:8080"},
		{"http://localhost:80/cb", "http://localhost"},
		{"http://[::1]:9000/cb", "http://[::1]:9000"},
	}
	for _, tc := range valid {
		got, ok := cspFormActionOrigin(tc.uri)
		if !ok || got != tc.want {
			t.Errorf("cspFormActionOrigin(%q) = (%q, %v), want (%q, true)", tc.uri, got, ok, tc.want)
		}
	}

	invalid := []string{
		"",
		"https://chatgpt.com; script-src 'unsafe-eval'/cb",
		"https://chatgpt.com/cb\r\nX-Inject: 1",
		"https://user:pass@chatgpt.com/cb",
		"https://chatgpt.com/cb#fragment",
		"http://example.com/cb",
		"https://10.0.0.5/cb",
		"https://*.example.com/cb",
		"https://bad..example.com/cb",
		"https://-bad.example.com/cb",
		"javascript:alert(1)",
	}
	for _, uri := range invalid {
		if got, ok := cspFormActionOrigin(uri); ok {
			t.Errorf("cspFormActionOrigin(%q) unexpectedly succeeded with %q", uri, got)
		}
	}
}

func TestConsentCSPAnd303SeeOther(t *testing.T) {
	db := openTestDB(t)
	applySchema(t, db)
	store := NewSQLStore(db)
	srv := newTrustTestServer(t, store, "tenant-csp", "route-csp")

	redirectURI := "https://alt-client.example.org:8443/oauth/cb"
	dcrStatus, reg := postDCR(t, srv, "AltClient", []string{redirectURI})
	if dcrStatus != http.StatusCreated {
		t.Fatalf("postDCR status=%d", dcrStatus)
	}
	clientID := reg["client_id"].(string)

	verifier := "verifier-consent-csp-303-test-0123456789abcdef"
	sum := sha256.Sum256([]byte(verifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authReqURL := srv.IssuerURL + "/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st-csp-303"},
		"resource":              {srv.RouteURL},
		"scope":                 {"mcp:tools"},
	}.Encode()

	extractChallenge := func(html string) string {
		m := challengeInputRe.FindStringSubmatch(html)
		if len(m) != 2 {
			t.Fatalf("missing challenge in consent HTML")
		}
		return m[1]
	}

	// 1. Consent page CSP must strictly include 'self' and the validated callback origin.
	rec := httptest.NewRecorder()
	srv.ServeAuthorize(rec, httptest.NewRequest(http.MethodGet, authReqURL, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ServeAuthorize status=%d want 200: %s", rec.Code, rec.Body.String())
	}
	csp := rec.Header().Get("Content-Security-Policy")
	wantDirective := "form-action 'self' https://alt-client.example.org:8443;"
	if !strings.Contains(csp, wantDirective) {
		t.Fatalf("CSP missing %q; got: %s", wantDirective, csp)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Approved — redirecting back to client") || !strings.Contains(body, "Denied — returning to client") {
		t.Fatalf("consent page missing updated approved/denied status text")
	}

	// 2. Native POST /oauth/consent/complete (approved) MUST return 303 See Other.
	ch := extractChallenge(body)
	if _, err := store.DecideConsentTransaction(ch, srv.Tenant, srv.RouteID, "key-op", true); err != nil {
		t.Fatalf("DecideConsentTransaction: %v", err)
	}
	compReq := httptest.NewRequest(http.MethodPost, srv.IssuerURL+"/consent/complete", strings.NewReader(url.Values{"challenge": {ch}}.Encode()))
	compReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, ck := range rec.Result().Cookies() {
		compReq.AddCookie(ck)
	}
	compRec := httptest.NewRecorder()
	srv.ServeConsentComplete(compRec, compReq)
	if compRec.Code != http.StatusSeeOther {
		t.Fatalf("ServeConsentComplete approved status=%d want 303 See Other: %s", compRec.Code, compRec.Body.String())
	}
	loc, err := url.Parse(compRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	if loc.Query().Get("state") != "st-csp-303" || loc.Query().Get("iss") != srv.IssuerURL || loc.Query().Get("code") == "" {
		t.Fatalf("unexpected callback redirect Location: %s", compRec.Header().Get("Location"))
	}

	// 3. Native POST /oauth/consent/complete (denied) MUST return 303 See Other.
	rec2 := httptest.NewRecorder()
	srv.ServeAuthorize(rec2, httptest.NewRequest(http.MethodGet, authReqURL, nil))
	ch2 := extractChallenge(rec2.Body.String())
	if _, err := store.DecideConsentTransaction(ch2, srv.Tenant, srv.RouteID, "key-op", false); err != nil {
		t.Fatalf("DecideConsentTransaction deny: %v", err)
	}
	denyReq := httptest.NewRequest(http.MethodPost, srv.IssuerURL+"/consent/complete", strings.NewReader(url.Values{"challenge": {ch2}}.Encode()))
	denyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, ck := range rec2.Result().Cookies() {
		denyReq.AddCookie(ck)
	}
	denyRec := httptest.NewRecorder()
	srv.ServeConsentComplete(denyRec, denyReq)
	if denyRec.Code != http.StatusSeeOther {
		t.Fatalf("ServeConsentComplete denied status=%d want 303 See Other: %s", denyRec.Code, denyRec.Body.String())
	}
	denyLoc, _ := url.Parse(denyRec.Header().Get("Location"))
	if denyLoc.Query().Get("error") != "access_denied" || denyLoc.Query().Get("state") != "st-csp-303" || denyLoc.Query().Get("iss") != srv.IssuerURL {
		t.Fatalf("unexpected deny Location: %s", denyRec.Header().Get("Location"))
	}

	// 4. Manual pairing POST /oauth/consent MUST return 303 See Other and never include pairing_secret in Location.
	pairingSecret := "pair_test_secret_303_never_leaked_012345"
	if err := store.ApproveGrantWithPairingSecret(clientID, srv.Tenant, srv.RouteID, pairingSecret, 15*time.Minute); err != nil {
		t.Fatalf("ApproveGrantWithPairingSecret: %v", err)
	}
	rec3 := httptest.NewRecorder()
	srv.ServeAuthorize(rec3, httptest.NewRequest(http.MethodGet, authReqURL, nil))
	ch3 := extractChallenge(rec3.Body.String())
	manForm := url.Values{
		"challenge":      {ch3},
		"client_id":      {clientID},
		"redirect_uri":   {redirectURI},
		"code_challenge": {codeChallenge},
		"state":          {"st-csp-303"},
		"resource":       {srv.RouteURL},
		"pairing_secret": {pairingSecret},
	}.Encode()
	manReq := httptest.NewRequest(http.MethodPost, srv.IssuerURL+"/consent", strings.NewReader(manForm))
	manReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	manRec := httptest.NewRecorder()
	srv.ServeConsent(manRec, manReq)
	if manRec.Code != http.StatusSeeOther {
		t.Fatalf("ServeConsent manual pairing status=%d want 303 See Other: %s", manRec.Code, manRec.Body.String())
	}
	if strings.Contains(manRec.Header().Get("Location"), pairingSecret) {
		t.Fatalf("pairing secret leaked into callback Location")
	}

	// 5. Loopback native callback origin must also be permitted in CSP.
	loopRedirect := "http://127.0.0.1:43210/callback"
	dcrLoopStatus, regLoop := postDCR(t, srv, "LoopClient", []string{loopRedirect})
	if dcrLoopStatus != http.StatusCreated {
		t.Fatalf("postDCR loop status=%d", dcrLoopStatus)
	}
	loopAuthURL := srv.IssuerURL + "/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {regLoop["client_id"].(string)},
		"redirect_uri":          {loopRedirect},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st-loop"},
		"resource":              {srv.RouteURL},
		"scope":                 {"mcp:tools"},
	}.Encode()
	loopRec := httptest.NewRecorder()
	srv.ServeAuthorize(loopRec, httptest.NewRequest(http.MethodGet, loopAuthURL, nil))
	if loopRec.Code != http.StatusOK {
		t.Fatalf("loop ServeAuthorize status=%d: %s", loopRec.Code, loopRec.Body.String())
	}
	if !strings.Contains(loopRec.Header().Get("Content-Security-Policy"), "form-action 'self' http://127.0.0.1:43210;") {
		t.Fatalf("loopback CSP mismatch: %s", loopRec.Header().Get("Content-Security-Policy"))
	}
}
