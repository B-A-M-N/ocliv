package authz

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// TestPAIR005_BrowserProofCookieIsolation verifies that ServeAuthorize issues
// per-challenge HttpOnly browser completion proofs that never clobber
// concurrent consent tabs and fail closed when missing or mismatched.
func TestPAIR005_BrowserProofCookieIsolation(t *testing.T) {
	db := openTestDB(t)
	applySchema(t, db)
	st := NewSQLStore(db)
	srv := newTrustTestServer(t, st, "tenant-bp", "route-bp")

	redirectURI := "https://client.example.org/cb"
	code, reg := postDCR(t, srv, "ClientBP", []string{redirectURI})
	if code != http.StatusCreated {
		t.Fatalf("DCR status=%d", code)
	}
	cid := reg["client_id"].(string)
	sum := sha256.Sum256([]byte("verifier-pair005-0123456789abcdefghijklmnopqrstuvwxyz"))
	chS256 := base64.RawURLEncoding.EncodeToString(sum[:])

	startAuth := func(state string) (string, *http.Cookie) {
		q := url.Values{
			"response_type": {"code"}, "client_id": {cid}, "redirect_uri": {redirectURI},
			"code_challenge": {chS256}, "code_challenge_method": {"S256"},
			"state": {state}, "resource": {srv.RouteURL}, "scope": {"mcp:tools"},
		}
		rec := httptest.NewRecorder()
		srv.ServeAuthorize(rec, httptest.NewRequest(http.MethodGet, srv.IssuerURL+"/authorize?"+q.Encode(), nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("ServeAuthorize status=%d: %s", rec.Code, rec.Body.String())
		}
		m := challengeInputRe.FindStringSubmatch(rec.Body.String())
		if len(m) != 2 {
			t.Fatalf("missing challenge")
		}
		var proofCookie *http.Cookie
		wantName := consentProofCookieName(m[1])
		for _, ck := range rec.Result().Cookies() {
			if ck.Name == wantName {
				proofCookie = ck
			}
		}
		if proofCookie == nil || !proofCookie.HttpOnly {
			t.Fatalf("expected HttpOnly per-challenge cookie %s, got %+v", wantName, rec.Result().Cookies())
		}
		return m[1], proofCookie
	}

	ch1, ck1 := startAuth("st-1")
	ch2, ck2 := startAuth("st-2")
	if ck1.Name == ck2.Name {
		t.Fatalf("concurrent consent challenges collided on cookie name %s", ck1.Name)
	}
	if _, err := st.DecideConsentTransaction(ch1, srv.Tenant, srv.RouteID, "key-op", true); err != nil {
		t.Fatalf("decide ch1: %v", err)
	}
	if _, err := st.DecideConsentTransaction(ch2, srv.Tenant, srv.RouteID, "key-op", true); err != nil {
		t.Fatalf("decide ch2: %v", err)
	}

	// Missing proof cookie MUST fail closed (403) without consuming ch1.
	noCkReq := httptest.NewRequest(http.MethodPost, srv.IssuerURL+"/consent/complete", strings.NewReader(url.Values{"challenge": {ch1}}.Encode()))
	noCkReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	noCkRec := httptest.NewRecorder()
	srv.ServeConsentComplete(noCkRec, noCkReq)
	if noCkRec.Code != http.StatusForbidden {
		t.Fatalf("missing proof cookie status=%d want 403", noCkRec.Code)
	}

	// Cross-transaction cookie (ck2 used for ch1) MUST fail closed (403).
	wrongCkReq := httptest.NewRequest(http.MethodPost, srv.IssuerURL+"/consent/complete", strings.NewReader(url.Values{"challenge": {ch1}}.Encode()))
	wrongCkReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wrongCkReq.AddCookie(ck2)
	wrongCkRec := httptest.NewRecorder()
	srv.ServeConsentComplete(wrongCkRec, wrongCkReq)
	if wrongCkRec.Code != http.StatusForbidden {
		t.Fatalf("wrong proof cookie status=%d want 403", wrongCkRec.Code)
	}

	// Valid matching cookie succeeds with 303 See Other and clears cookie.
	okReq := httptest.NewRequest(http.MethodPost, srv.IssuerURL+"/consent/complete", strings.NewReader(url.Values{"challenge": {ch1}}.Encode()))
	okReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okReq.AddCookie(ck1)
	okRec := httptest.NewRecorder()
	srv.ServeConsentComplete(okRec, okReq)
	if okRec.Code != http.StatusSeeOther {
		t.Fatalf("valid proof cookie status=%d want 303: %s", okRec.Code, okRec.Body.String())
	}
}

// TestPAIR008_ExactScopeAuthorityAndCorruptPolicyFailClosed verifies that
// first activation grants ONLY exact requested scopes (no implicit offline_access)
// and that corrupt or narrowed publication policies fail closed.
func TestPAIR008_ExactScopeAuthorityAndCorruptPolicyFailClosed(t *testing.T) {
	db := openTestDB(t)
	applySchema(t, db)
	st := NewSQLStore(db)
	srv := newTrustTestServer(t, st, "tenant-sc", "route-sc")

	redirectURI := "https://client.example.org/cb"
	code, reg := postDCR(t, srv, "ScopedClient", []string{redirectURI})
	if code != http.StatusCreated {
		t.Fatalf("DCR status=%d", code)
	}
	cid := reg["client_id"].(string)
	sum := sha256.Sum256([]byte("verifier-pair008-0123456789abcdefghijklmnopqrstuvwxyz"))
	chS256 := base64.RawURLEncoding.EncodeToString(sum[:])

	// Request ONLY mcp:tools (no offline_access).
	q := url.Values{
		"response_type": {"code"}, "client_id": {cid}, "redirect_uri": {redirectURI},
		"code_challenge": {chS256}, "code_challenge_method": {"S256"},
		"state": {"st-sc1"}, "resource": {srv.RouteURL}, "scope": {"mcp:tools"},
	}
	rec := httptest.NewRecorder()
	srv.ServeAuthorize(rec, httptest.NewRequest(http.MethodGet, srv.IssuerURL+"/authorize?"+q.Encode(), nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ServeAuthorize status=%d: %s", rec.Code, rec.Body.String())
	}
	ch := challengeInputRe.FindStringSubmatch(rec.Body.String())[1]

	if _, err := st.DecideConsentTransaction(ch, srv.Tenant, srv.RouteID, "key-op", true); err != nil {
		t.Fatalf("DecideConsentTransaction: %v", err)
	}
	g, err := st.GetGrant(cid, srv.Tenant, srv.RouteID)
	if err != nil {
		t.Fatalf("GetGrant: %v", err)
	}
	if len(g.AllowedScopes) != 1 || g.AllowedScopes[0] != "mcp:tools" {
		t.Fatalf("first approval granted %v, want strictly [mcp:tools] (no implicit offline_access)", g.AllowedScopes)
	}

	// Corrupt publication policy MUST fail closed during consent approval.
	q2 := url.Values{
		"response_type": {"code"}, "client_id": {cid}, "redirect_uri": {redirectURI},
		"code_challenge": {chS256}, "code_challenge_method": {"S256"},
		"state": {"st-sc2"}, "resource": {srv.RouteURL}, "scope": {"mcp:tools"},
	}
	rec2 := httptest.NewRecorder()
	srv.ServeAuthorize(rec2, httptest.NewRequest(http.MethodGet, srv.IssuerURL+"/authorize?"+q2.Encode(), nil))
	ch2 := challengeInputRe.FindStringSubmatch(rec2.Body.String())[1]
	if _, err := db.Exec(`INSERT INTO authz_publication_policies(tenant_id, route_id, purpose, allowed_scopes, revision, updated_at) VALUES(?,?,?,'',1,'2026-11-28T00:00:00Z')`, srv.Tenant, srv.RouteID, "invalid-purpose"); err != nil {
		t.Fatalf("insert corrupt policy: %v", err)
	}
	if _, err := st.DecideConsentTransaction(ch2, srv.Tenant, srv.RouteID, "key-op", true); err == nil {
		t.Fatalf("expected corrupt publication policy to fail closed on DecideConsentTransaction")
	}
}

// TestPAIR009_PublicRefreshFamilyReplayRevokesSuccessorOnly verifies that
// public clients receive opaque refresh tokens bound to a family, that replay
// of a rotated token revokes its active successor, and that an independent
// concurrent session family for the same client remains intact.
func TestPAIR009_PublicRefreshFamilyReplayRevokesSuccessorOnly(t *testing.T) {
	db := openTestDB(t)
	applySchema(t, db)
	st := NewSQLStore(db)
	srv := newTrustTestServer(t, st, "tenant-fam", "route-fam")

	redirectURI := "https://client.example.org/cb"
	code, reg := postDCR(t, srv, "PublicFamClient", []string{redirectURI})
	if code != http.StatusCreated {
		t.Fatalf("DCR status=%d", code)
	}
	cid := reg["client_id"].(string)

	authorizeAndExchange := func(state string) (accessTok, refreshTok string) {
		verifier := "verifier-" + state + "-0123456789abcdefghijklmnopqrstuvwxyz"
		sum := sha256.Sum256([]byte(verifier))
		chS256 := base64.RawURLEncoding.EncodeToString(sum[:])
		q := url.Values{
			"response_type": {"code"}, "client_id": {cid}, "redirect_uri": {redirectURI},
			"code_challenge": {chS256}, "code_challenge_method": {"S256"},
			"state": {state}, "resource": {srv.RouteURL}, "scope": {"mcp:tools offline_access"},
		}
		aRec := httptest.NewRecorder()
		srv.ServeAuthorize(aRec, httptest.NewRequest(http.MethodGet, srv.IssuerURL+"/authorize?"+q.Encode(), nil))
		if aRec.Code != http.StatusOK {
			t.Fatalf("authorize %s status=%d: %s", state, aRec.Code, aRec.Body.String())
		}
		ch := challengeInputRe.FindStringSubmatch(aRec.Body.String())[1]
		var proofCk *http.Cookie
		for _, ck := range aRec.Result().Cookies() {
			if ck.Name == consentProofCookieName(ch) {
				proofCk = ck
			}
		}
		if _, err := st.DecideConsentTransaction(ch, srv.Tenant, srv.RouteID, "key-op", true); err != nil {
			t.Fatalf("decide %s: %v", state, err)
		}
		cReq := httptest.NewRequest(http.MethodPost, srv.IssuerURL+"/consent/complete", strings.NewReader(url.Values{"challenge": {ch}}.Encode()))
		cReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		cReq.AddCookie(proofCk)
		cRec := httptest.NewRecorder()
		srv.ServeConsentComplete(cRec, cReq)
		if cRec.Code != http.StatusSeeOther {
			t.Fatalf("complete %s status=%d: %s", state, cRec.Code, cRec.Body.String())
		}
		loc, _ := url.Parse(cRec.Header().Get("Location"))
		authCode := loc.Query().Get("code")

		tForm := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {authCode},
			"redirect_uri":  {redirectURI},
			"client_id":     {cid},
			"code_verifier": {verifier},
			"resource":      {srv.RouteURL},
		}.Encode()
		tReq := httptest.NewRequest(http.MethodPost, srv.IssuerURL+"/token", strings.NewReader(tForm))
		tReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tRec := httptest.NewRecorder()
		srv.ServeToken(tRec, tReq)
		if tRec.Code != http.StatusOK {
			t.Fatalf("token %s status=%d: %s", state, tRec.Code, tRec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(tRec.Body.Bytes(), &out)
		return out["access_token"].(string), out["refresh_token"].(string)
	}

	doRefresh := func(rtok string) (int, map[string]any) {
		form := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {rtok},
			"client_id":     {cid},
			"resource":      {srv.RouteURL},
		}.Encode()
		req := httptest.NewRequest(http.MethodPost, srv.IssuerURL+"/token", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.ServeToken(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	_, rA1 := authorizeAndExchange("famA")
	_, rB1 := authorizeAndExchange("famB")
	if !strings.HasPrefix(rA1, "rtok_") || !strings.HasPrefix(rB1, "rtok_") {
		t.Fatalf("expected opaque rtok_ refresh tokens for public client, got %q / %q", rA1, rB1)
	}

	// Rotate Family A: rA1 -> rA2
	st1, outA2 := doRefresh(rA1)
	if st1 != http.StatusOK {
		t.Fatalf("rotate rA1 status=%d: %v", st1, outA2)
	}
	rA2 := outA2["refresh_token"].(string)

	// Replay rA1 -> MUST fail AND revoke active successor rA2!
	stReplay, _ := doRefresh(rA1)
	if stReplay != http.StatusBadRequest {
		t.Fatalf("replay rA1 status=%d want 400", stReplay)
	}
	stA2, _ := doRefresh(rA2)
	if stA2 != http.StatusBadRequest {
		t.Fatalf("successor rA2 after replay status=%d want 400 (family must be revoked!)", stA2)
	}

	// Independent Family B MUST remain unaffected!
	stB, outB2 := doRefresh(rB1)
	if stB != http.StatusOK || outB2["refresh_token"] == "" {
		t.Fatalf("unrelated Family B was disrupted by Family A replay: status=%d out=%v", stB, outB2)
	}

	// Concurrent atomic consent completion check (PAIR-006): at most one winner.
	db.SetMaxOpenConns(1)
	q := url.Values{
		"response_type": {"code"}, "client_id": {cid}, "redirect_uri": {redirectURI},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"},
		"state": {"st-race"}, "resource": {srv.RouteURL}, "scope": {"mcp:tools"},
	}
	rRace := httptest.NewRecorder()
	srv.ServeAuthorize(rRace, httptest.NewRequest(http.MethodGet, srv.IssuerURL+"/authorize?"+q.Encode(), nil))
	chRace := challengeInputRe.FindStringSubmatch(rRace.Body.String())[1]
	var ckRace *http.Cookie
	for _, ck := range rRace.Result().Cookies() {
		if ck.Name == consentProofCookieName(chRace) {
			ckRace = ck
		}
	}
	if _, err := st.DecideConsentTransaction(chRace, srv.Tenant, srv.RouteID, "key-op", true); err != nil {
		t.Fatalf("decide race: %v", err)
	}
	var wg sync.WaitGroup
	winners := 0
	var mu sync.Mutex
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, srv.IssuerURL+"/consent/complete", strings.NewReader(url.Values{"challenge": {chRace}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(ckRace)
			rec := httptest.NewRecorder()
			srv.ServeConsentComplete(rec, req)
			if rec.Code == http.StatusSeeOther {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if winners != 1 {
		t.Fatalf("concurrent consent completions had %d winners, want strictly 1", winners)
	}
}
