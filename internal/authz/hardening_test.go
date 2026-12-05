package authz

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAuditSEC005_TokenAndRegisterNoCacheHeaders(t *testing.T) {
	issuer, err := NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	st := NewMemStore()
	srv := NewServer(issuer, st, "t1", "route1", "https://mcp.example.test/r/route1/mcp", "https://mcp.example.test/r/route1/oauth")

	// Token endpoint error response must still carry no-store / no-cache.
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("grant_type=unknown"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.ServeToken(rec, req)
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("ServeToken Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("Pragma"); got != "no-cache" {
		t.Fatalf("ServeToken Pragma = %q, want no-cache", got)
	}

	// Register endpoint must carry no-store / no-cache.
	regReq := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(`{"client_name":"c","redirect_uris":["https://app.example.test/cb"]}`))
	regRec := httptest.NewRecorder()
	srv.ServeRegister(regRec, regReq)
	if got := regRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("ServeRegister Cache-Control = %q, want no-store", got)
	}
	if got := regRec.Header().Get("Pragma"); got != "no-cache" {
		t.Fatalf("ServeRegister Pragma = %q, want no-cache", got)
	}
}

func TestAuditSEC006_EmptyRefreshScopeRejectedWithoutBurning(t *testing.T) {
	issuer, err := NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	st := NewMemStore()
	srv := NewServer(issuer, st, "t1", "route1", "https://mcp.example.test/r/route1/mcp", "https://mcp.example.test/r/route1/oauth")
	clientID := "cli-empty-scope"
	if err := st.RegisterClient(Client{ID: clientID, Tenant: "t1", Route: "route1", RedirectURIs: []string{"https://app.example.test/cb"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGrant(Grant{ClientID: clientID, Tenant: "t1", Route: "route1", Status: GrantActive}); err != nil {
		t.Fatal(err)
	}
	refresh, err := issuer.Mint(TokenClaims{
		Issuer:    srv.IssuerURL,
		Subject:   clientID,
		Audience:  srv.RouteURL,
		Tenant:    "t1",
		Route:     "route1",
		Scope:     "", // intentionally empty
		Expiry:    time.Now().Add(time.Hour).Unix(),
		ID:        "jti-empty-scope-ref",
		TokenType: "refresh",
	})
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {refresh},
		"resource":      {srv.RouteURL},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.ServeToken(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty-scope refresh returned %d, want 400", rec.Code)
	}
	if rev, err := st.IsTokenRevoked("jti-empty-scope-ref", "t1", "route1"); err != nil || rev {
		t.Fatalf("empty-scope refresh should be rejected BEFORE burning (revoked=%v err=%v)", rev, err)
	}
}

func TestAuditSEC011_ClientRegistrationRouteMismatchRejected(t *testing.T) {
	issuer, err := NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	st := NewMemStore()
	routeURL := "https://mcp.example.test/r/route-b/mcp"
	issuerURL := "https://mcp.example.test/r/route-b/oauth"
	// Client registered for route-a, with an inconsistent persisted grant row
	// injected directly for route-b to verify AuthorizeClaims defense-in-depth.
	if err := st.RegisterClient(Client{ID: "cli-cross", Tenant: "t1", Route: "route-a", RedirectURIs: []string{"https://app.example.test/cb"}}); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	st.grants[grantKey("cli-cross", "t1", "route-b")] = &Grant{ClientID: "cli-cross", Tenant: "t1", Route: "route-b", Status: GrantActive}
	st.mu.Unlock()
	tok, err := issuer.Mint(TokenClaims{
		Issuer:   issuerURL,
		Subject:  "cli-cross",
		Audience: routeURL,
		Tenant:   "t1",
		Route:    "route-b",
		Scope:    "mcp:tools",
		Expiry:   time.Now().Add(time.Hour).Unix(),
		ID:       "jti-cross-route",
	})
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthorizer(issuer, st)
	req := httptest.NewRequest(http.MethodPost, routeURL, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if _, err := a.AuthorizeClaims(req, routeURL, issuerURL, "t1", "route-b"); err == nil {
		t.Fatal("expected cross-route client registration to fail closed at AuthorizeClaims")
	}
}

func TestAuditSEC014_RejectQueryCredentialsAndDuplicateFormParams(t *testing.T) {
	issuer, err := NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	st := NewMemStore()
	srv := NewServer(issuer, st, "t1", "route1", "https://mcp.example.test/r/route1/mcp", "https://mcp.example.test/r/route1/oauth")

	// Credentials in query string on /oauth/token must be rejected.
	req := httptest.NewRequest(http.MethodPost, "/oauth/token?client_secret=leaked&grant_type=refresh_token", strings.NewReader("grant_type=refresh_token"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.ServeToken(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("query client_secret on ServeToken returned %d, want 400", rec.Code)
	}

	// Token in query string on /oauth/revoke must be rejected.
	revReq := httptest.NewRequest(http.MethodPost, "/oauth/revoke?token=secret-tok", strings.NewReader("token=secret-tok"))
	revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revRec := httptest.NewRecorder()
	srv.ServeRevoke(revRec, revReq)
	if revRec.Code != http.StatusBadRequest {
		t.Fatalf("query token on ServeRevoke returned %d, want 400", revRec.Code)
	}

	// Conflicting Basic Auth and form client_id must be rejected.
	confReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("grant_type=refresh_token&client_id=other&refresh_token=abc"))
	confReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	confReq.SetBasicAuth("primary", "sec")
	confRec := httptest.NewRecorder()
	srv.ServeToken(confRec, confReq)
	if confRec.Code != http.StatusBadRequest {
		t.Fatalf("conflicting Basic/form client_id returned %d, want 400", confRec.Code)
	}
}

func TestAuditSEC006_OIDCEgressDisablesProxyAndBlocksSpecialUseIPs(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9999")

	c := &OIDCClient{}
	hc := c.httpClient()
	tr, ok := hc.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", hc.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("OIDC transport must explicitly disable inherited Proxy behavior")
	}

	blocked := []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "192.0.2.1", "198.18.0.1",
		"198.51.100.1", "203.0.113.1", "240.0.0.1", "0.0.0.0",
		"::1", "fc00::1", "fe80::1", "2001:db8::1", "100::1",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if !isBlockedOIDCEgressIP(ip) {
			t.Errorf("expected %s to be blocked by OIDC egress policy", s)
		}
	}
	if isBlockedOIDCEgressIP(net.ParseIP("93.184.216.34")) {
		t.Error("expected public IPv4 93.184.216.34 to be allowed")
	}
}

func TestAuditR3006_WrongRedirectDoesNotBurnCodeWhileBadPKCEBurnsFailClosed(t *testing.T) {
	issuer, err := NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	st := NewMemStore()
	srv := NewServer(issuer, st, "t1", "route1", "https://mcp.example.test/r/route1/mcp", "https://mcp.example.test/r/route1/oauth")
	clientID := "cli-pkce"
	redir := "https://app.example.test/cb"
	if err := st.RegisterClient(Client{ID: clientID, Tenant: "t1", Route: "route1", RedirectURIs: []string{redir}}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGrant(Grant{ClientID: clientID, Tenant: "t1", Route: "route1", Status: GrantActive}); err != nil {
		t.Fatal(err)
	}
	goodVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sum := sha256.Sum256([]byte(goodVerifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if err := st.CreateCode(Code{
		Code:            "code-valid-1",
		ClientID:        clientID,
		Tenant:          "t1",
		Route:           "route1",
		RedirectURI:     redir,
		Challenge:       challenge,
		ChallengeMethod: "S256",
		Scope:           "mcp:tools offline_access",
		ExpiresAt:       time.Now().Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Wrong redirect_uri must fail WITHOUT consuming the code.
	badRedirForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"code-valid-1"},
		"client_id":     {clientID},
		"redirect_uri":  {"https://other.example.test/cb"},
		"code_verifier": {goodVerifier},
		"resource":      {srv.RouteURL},
	}
	badRedirReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(badRedirForm.Encode()))
	badRedirReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badRedirRec := httptest.NewRecorder()
	srv.ServeToken(badRedirRec, badRedirReq)
	if badRedirRec.Code != http.StatusBadRequest {
		t.Fatalf("wrong redirect_uri returned %d, want 400", badRedirRec.Code)
	}

	// Subsequent legitimate attempt with the real redirect_uri & verifier succeeds.
	goodForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"code-valid-1"},
		"client_id":     {clientID},
		"redirect_uri":  {redir},
		"code_verifier": {goodVerifier},
		"resource":      {srv.RouteURL},
	}
	goodReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(goodForm.Encode()))
	goodReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	goodRec := httptest.NewRecorder()
	srv.ServeToken(goodRec, goodReq)
	if goodRec.Code != http.StatusOK {
		t.Fatalf("valid exchange after wrong redirect_uri returned %d (%s), want 200", goodRec.Code, goodRec.Body.String())
	}

	// Failed PKCE burns a fresh code fail-closed (preventing brute force).
	if err := st.CreateCode(Code{
		Code:            "code-pkce-burn",
		ClientID:        clientID,
		Tenant:          "t1",
		Route:           "route1",
		RedirectURI:     redir,
		Challenge:       challenge,
		ChallengeMethod: "S256",
		Scope:           "mcp:tools offline_access",
		ExpiresAt:       time.Now().Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	badPKCEForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"code-pkce-burn"},
		"client_id":     {clientID},
		"redirect_uri":  {redir},
		"code_verifier": {"wrong-verifier-value-that-fails-pkce-check-12345"},
		"resource":      {srv.RouteURL},
	}
	badPKCEReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(badPKCEForm.Encode()))
	badPKCEReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badPKCERec := httptest.NewRecorder()
	srv.ServeToken(badPKCERec, badPKCEReq)
	if badPKCERec.Code != http.StatusBadRequest {
		t.Fatalf("bad PKCE returned %d, want 400", badPKCERec.Code)
	}
	// Replaying code-pkce-burn even with the right verifier must now fail.
	replayForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"code-pkce-burn"},
		"client_id":     {clientID},
		"redirect_uri":  {redir},
		"code_verifier": {goodVerifier},
		"resource":      {srv.RouteURL},
	}
	replayReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(replayForm.Encode()))
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayRec := httptest.NewRecorder()
	srv.ServeToken(replayRec, replayReq)
	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("replaying PKCE-burned code returned %d, want 400", replayRec.Code)
	}
}

func TestAuditR4005_FailedOpaqueRefreshInsertRollsBackCodeConsumption(t *testing.T) {
	st := NewMemStore()
	if err := st.RegisterClient(Client{ID: "cli-tx", Tenant: "t1", Route: "route1", ClientMode: "confidential", RedirectURIs: []string{"https://app.example.test/cb"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGrant(Grant{ClientID: "cli-tx", Tenant: "t1", Route: "route1", Status: GrantActive}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCode(Code{
		Code:            "code-atomic-1",
		ClientID:        "cli-tx",
		Tenant:          "t1",
		Route:           "route1",
		RedirectURI:     "https://app.example.test/cb",
		Challenge:       "ch",
		ChallengeMethod: "S256",
		Scope:           "mcp:tools offline_access",
		ExpiresAt:       time.Now().Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	// Inject a failing opaque refresh (empty TokenHash) to prove rollback leaves code unconsumed.
	if _, err := st.ConsumeCodeWithOpaqueRefresh("code-atomic-1", "cli-tx", "t1", "route1", &OpaqueRefresh{TokenHash: ""}); err == nil {
		t.Fatal("expected invalid opaque refresh to fail atomic code exchange")
	}
	// Code must still be unconsumed and exchangeable with a valid opaque refresh.
	if _, err := st.ConsumeCodeWithOpaqueRefresh("code-atomic-1", "cli-tx", "t1", "route1", &OpaqueRefresh{
		TokenHash: "valid-hash-1", ClientID: "cli-tx", Tenant: "t1", Route: "route1", Scope: "mcp:tools offline_access",
		ExpiresAt: time.Now().Add(time.Hour), AbsoluteExpiresAt: time.Now().Add(24 * time.Hour), LastUsedAt: time.Now(),
	}); err != nil {
		t.Fatalf("valid retry after failed refresh insert should succeed, got: %v", err)
	}
}

func TestAuditR5005_SQLiteConsumeCodeWithOpaqueRefreshRollbackAndValidation(t *testing.T) {
	db := openTestDB(t)
	applySchema(t, db)
	st := NewSQLStore(db)
	now := time.Now().UTC()

	if err := st.RegisterClient(Client{
		ID:           "cli-sql-tx",
		Tenant:       "t1",
		Route:        "route1",
		ClientMode:   "confidential",
		RedirectURIs: []string{"https://app.example.test/cb"},
		CreatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGrant(Grant{ClientID: "cli-sql-tx", Tenant: "t1", Route: "route1", Status: GrantActive}); err != nil {
		t.Fatal(err)
	}
	// Pre-insert an existing opaque refresh row so a duplicate TokenHash triggers a
	// genuine SQLite PRIMARY KEY / UNIQUE constraint failure AFTER UPDATE authz_codes.
	if err := st.CreateOpaqueRefresh(OpaqueRefresh{
		TokenHash:         "dup-hash-sql",
		ClientID:          "cli-sql-tx",
		Tenant:            "t1",
		Route:             "route1",
		Scope:             "mcp:tools offline_access",
		ExpiresAt:         now.Add(time.Hour),
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		LastUsedAt:        now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCode(Code{
		Code:            "code-sql-rollback-1",
		ClientID:        "cli-sql-tx",
		Tenant:          "t1",
		Route:           "route1",
		RedirectURI:     "https://app.example.test/cb",
		Challenge:       "ch",
		ChallengeMethod: "S256",
		Scope:           "mcp:tools offline_access",
		ExpiresAt:       now.Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Scope mismatch must fail before committing.
	if _, err := st.ConsumeCodeWithOpaqueRefresh("code-sql-rollback-1", "cli-sql-tx", "t1", "route1", &OpaqueRefresh{
		TokenHash:         "fresh-hash-bad-scope",
		ClientID:          "cli-sql-tx",
		Tenant:            "t1",
		Route:             "route1",
		Scope:             "mcp:tools", // mismatches code scope
		ExpiresAt:         now.Add(time.Hour),
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		LastUsedAt:        now,
	}); err == nil {
		t.Fatal("expected scope mismatch to fail ConsumeCodeWithOpaqueRefresh")
	}

	// Duplicate TokenHash triggers a real SQLite constraint error after UPDATE authz_codes.
	if _, err := st.ConsumeCodeWithOpaqueRefresh("code-sql-rollback-1", "cli-sql-tx", "t1", "route1", &OpaqueRefresh{
		TokenHash:         "dup-hash-sql",
		ClientID:          "cli-sql-tx",
		Tenant:            "t1",
		Route:             "route1",
		Scope:             "mcp:tools offline_access",
		ExpiresAt:         now.Add(time.Hour),
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		LastUsedAt:        now,
	}); err == nil {
		t.Fatal("expected duplicate TokenHash to fail SQLite transaction")
	}

	// Verify SQLite rolled back consumed_at to NULL so the code is still peekable and redeemable.
	if _, err := st.PeekCode("code-sql-rollback-1", "cli-sql-tx", "t1", "route1"); err != nil {
		t.Fatalf("code should remain unconsumed after SQLite rollback, got: %v", err)
	}
	if _, err := st.ConsumeCodeWithOpaqueRefresh("code-sql-rollback-1", "cli-sql-tx", "t1", "route1", &OpaqueRefresh{
		TokenHash:         "fresh-hash-ok",
		ClientID:          "cli-sql-tx",
		Tenant:            "t1",
		Route:             "route1",
		Scope:             "mcp:tools offline_access",
		ExpiresAt:         now.Add(time.Hour),
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		LastUsedAt:        now,
	}); err != nil {
		t.Fatalf("retry with fresh TokenHash after SQLite rollback should succeed, got: %v", err)
	}

	// Verify RotateOpaqueRefresh rejects empty-scope rows BEFORE burning them.
	if err := st.CreateOpaqueRefresh(OpaqueRefresh{
		TokenHash:         "empty-scope-sql",
		ClientID:          "cli-sql-tx",
		Tenant:            "t1",
		Route:             "route1",
		Scope:             "",
		ExpiresAt:         now.Add(time.Hour),
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		LastUsedAt:        now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RotateOpaqueRefresh("empty-scope-sql", "next-hash-sql", "cli-sql-tx", "t1", "route1", "mcp:tools", now, time.Hour); err == nil {
		t.Fatal("expected RotateOpaqueRefresh to reject empty-scope row")
	}
	// OCL-R10-011: GetOpaqueRefresh also rejects empty-scope rows at lookup time,
	// while SQLite confirms the rejected row was NOT burned.
	if _, err := st.GetOpaqueRefresh("empty-scope-sql", "cli-sql-tx", "t1", "route1"); err == nil {
		t.Fatal("expected GetOpaqueRefresh to reject empty-scope row")
	}
	var revokedAt sql.NullString
	if err := db.QueryRow(`SELECT revoked_at FROM authz_opaque_refresh WHERE token_hash='empty-scope-sql'`).Scan(&revokedAt); err != nil {
		t.Fatal(err)
	}
	if revokedAt.Valid {
		t.Fatal("empty-scope opaque refresh row must NOT be burned when rejected")
	}
}

func TestAuditR6007_SQLiteTransactionalGrantRevocationAndExpiryInvariant(t *testing.T) {
	db := openTestDB(t)
	applySchema(t, db)
	st := NewSQLStore(db)
	now := time.Now().UTC()

	if err := st.RegisterClient(Client{
		ID:           "cli-r6-tx",
		Tenant:       "t1",
		Route:        "route1",
		ClientMode:   "confidential",
		RedirectURIs: []string{"https://app.example.test/cb"},
		CreatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGrant(Grant{ClientID: "cli-r6-tx", Tenant: "t1", Route: "route1", Status: GrantActive}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCode(Code{
		Code:            "code-r6-1",
		ClientID:        "cli-r6-tx",
		Tenant:          "t1",
		Route:           "route1",
		RedirectURI:     "https://app.example.test/cb",
		Challenge:       "ch",
		ChallengeMethod: "S256",
		Scope:           "mcp:tools offline_access",
		ExpiresAt:       now.Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Expiry > AbsoluteExpiresAt must be rejected atomically without burning code.
	if _, err := st.ConsumeCodeWithOpaqueRefresh("code-r6-1", "cli-r6-tx", "t1", "route1", &OpaqueRefresh{
		TokenHash:         "hash-bad-exp",
		ClientID:          "cli-r6-tx",
		Tenant:            "t1",
		Route:             "route1",
		Scope:             "mcp:tools offline_access",
		ExpiresAt:         now.Add(48 * time.Hour),
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		LastUsedAt:        now,
	}); err == nil {
		t.Fatal("expected ExpiresAt > AbsoluteExpiresAt to fail")
	}

	// Concurrent grant revocation before issuance commit must fail closed inside the tx.
	if err := st.RevokeGrant("cli-r6-tx", "t1", "route1"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsumeCodeWithOpaqueRefresh("code-r6-1", "cli-r6-tx", "t1", "route1", nil); err == nil {
		t.Fatal("expected revoked grant to fail ConsumeCodeWithOpaqueRefresh inside tx")
	}
}

func TestAuditR7010_R7011_SQLiteTransactionalPolicyAndExpectedRefreshScope(t *testing.T) {
	db := openTestDB(t)
	applySchema(t, db)
	st := NewSQLStore(db)
	now := time.Now().UTC()

	if err := st.RegisterClient(Client{
		ID:           "cli-r7-pol",
		Tenant:       "t1",
		Route:        "route1",
		ClientMode:   "confidential",
		RedirectURIs: []string{"https://app.example.test/cb"},
		CreatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGrant(Grant{ClientID: "cli-r7-pol", Tenant: "t1", Route: "route1", Status: GrantActive}); err != nil {
		t.Fatal(err)
	}
	// Enable an active federated visitor auth policy on route1. A non-federated
	// grant must now fail closed INSIDE ConsumeCodeWithOpaqueRefresh (OCL-R7-010).
	if err := st.SetVisitorAuthPolicy(VisitorAuthPolicy{
		TenantID:        "t1",
		RouteID:         "route1",
		Mode:            VisitorAuthModeFederated,
		Issuer:          "https://idp.example.test",
		ClientID:        "idp-cli",
		AllowedSubjects: []string{"user-1"},
		Enabled:         true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCode(Code{
		Code:            "code-r7-fed",
		ClientID:        "cli-r7-pol",
		Tenant:          "t1",
		Route:           "route1",
		RedirectURI:     "https://app.example.test/cb",
		Challenge:       "ch",
		ChallengeMethod: "S256",
		Scope:           "mcp:tools offline_access",
		ExpiresAt:       now.Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsumeCodeWithOpaqueRefresh("code-r7-fed", "cli-r7-pol", "t1", "route1", nil); err == nil {
		t.Fatal("expected non-federated grant to fail inside ConsumeCodeWithOpaqueRefresh when federated policy is active")
	}

	// OCL-R8-013: RotateOpaqueRefresh and ExtendOpaqueRefresh MUST ALSO reject
	// non-federated grants inside the SQLite tx while the federated policy is active!
	if err := st.CreateOpaqueRefresh(OpaqueRefresh{
		TokenHash:         "hash-r7-scope",
		ClientID:          "cli-r7-pol",
		Tenant:            "t1",
		Route:             "route1",
		Scope:             "mcp:tools",
		ExpiresAt:         now.Add(time.Hour),
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		LastUsedAt:        now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RotateOpaqueRefresh("hash-r7-scope", "hash-r7-blocked", "cli-r7-pol", "t1", "route1", "mcp:tools", now, time.Hour); err == nil {
		t.Fatal("expected RotateOpaqueRefresh to fail inside tx when federated policy rejects non-federated grant")
	}
	if _, err := st.ExtendOpaqueRefresh("hash-r7-scope", "cli-r7-pol", "t1", "route1", "mcp:tools", now, time.Hour); err == nil {
		t.Fatal("expected ExtendOpaqueRefresh to fail inside tx when federated policy rejects non-federated grant")
	}

	// Revoke federated policy so non-federated grant is authorized again, then
	// verify OCL-R7-011 expected-scope predicate rejects mismatched expectedScope
	// BEFORE burning or extending, and succeeds with exact matching scope.
	if _, err := st.RevokeVisitorAuthPolicy("t1", "route1"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RotateOpaqueRefresh("hash-r7-scope", "hash-r7-next", "cli-r7-pol", "t1", "route1", "mcp:tools offline_access", now, time.Hour); err == nil {
		t.Fatal("expected RotateOpaqueRefresh to reject mismatched expectedScope")
	}
	if _, err := st.ExtendOpaqueRefresh("hash-r7-scope", "cli-r7-pol", "t1", "route1", "mcp:tools offline_access", now, time.Hour); err == nil {
		t.Fatal("expected ExtendOpaqueRefresh to reject mismatched expectedScope")
	}
	// Token must remain unburned and rotate cleanly with the exact matching expectedScope.
	if _, err := st.RotateOpaqueRefresh("hash-r7-scope", "hash-r7-next", "cli-r7-pol", "t1", "route1", "mcp:tools", now, time.Hour); err != nil {
		t.Fatalf("expected RotateOpaqueRefresh with exact expectedScope to succeed, got: %v", err)
	}
}

func TestAuditR9010_R9013_PublicJWTRefreshTxEmptyExpectedScopeAndCorruptPolicyJSON(t *testing.T) {
	db := openTestDB(t)
	applySchema(t, db)
	st := NewSQLStore(db)
	now := time.Now().UTC()

	if err := st.RegisterClient(Client{
		ID:           "cli-r9-jwt",
		Tenant:       "t1",
		Route:        "route1",
		ClientMode:   "confidential",
		RedirectURIs: []string{"https://app.example.test/cb"},
		CreatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGrant(Grant{ClientID: "cli-r9-jwt", Tenant: "t1", Route: "route1", Status: GrantActive}); err != nil {
		t.Fatal(err)
	}

	// OCL-R9-012: Empty expectedScope must be rejected on live opaque refresh rotation & extension.
	if err := st.CreateOpaqueRefresh(OpaqueRefresh{
		TokenHash:         "hash-r9-empty-exp",
		ClientID:          "cli-r9-jwt",
		Tenant:            "t1",
		Route:             "route1",
		Scope:             "mcp:tools",
		ExpiresAt:         now.Add(time.Hour),
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		LastUsedAt:        now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RotateOpaqueRefresh("hash-r9-empty-exp", "hash-r9-next", "cli-r9-jwt", "t1", "route1", "", now, time.Hour); err == nil {
		t.Fatal("expected RotateOpaqueRefresh to reject empty expectedScope on live token")
	}
	if _, err := st.ExtendOpaqueRefresh("hash-r9-empty-exp", "cli-r9-jwt", "t1", "route1", "", now, time.Hour); err == nil {
		t.Fatal("expected ExtendOpaqueRefresh to reject empty expectedScope on live token")
	}

	// OCL-R9-011: BurnRefreshTokenAuthorized burns once when active, returns false on replay.
	burned, err := st.BurnRefreshTokenAuthorized("jti-r9-1", "cli-r9-jwt", "t1", "route1", "mcp:tools offline_access")
	if err != nil || !burned {
		t.Fatalf("first BurnRefreshTokenAuthorized got (%v, %v), want (true, nil)", burned, err)
	}
	burned2, err := st.BurnRefreshTokenAuthorized("jti-r9-1", "cli-r9-jwt", "t1", "route1", "mcp:tools offline_access")
	if err != nil || burned2 {
		t.Fatalf("replay BurnRefreshTokenAuthorized got (%v, %v), want (false, nil)", burned2, err)
	}

	// OCL-R9-010: validateGrantPolicyLive preserves errors.Is(..., ErrFederatedPolicyRequired).
	if err := st.SetVisitorAuthPolicy(VisitorAuthPolicy{
		TenantID:        "t1",
		RouteID:         "route1",
		Mode:            VisitorAuthModeFederated,
		Issuer:          "https://idp.example.test",
		ClientID:        "idp-cli",
		AllowedSubjects: []string{"user-1"},
		Enabled:         true,
	}); err != nil {
		t.Fatal(err)
	}
	g, err := st.GetGrant("cli-r9-jwt", "t1", "route1")
	if err != nil {
		t.Fatal(err)
	}
	polErr := validateGrantPolicyLive(st, g, "t1", "route1")
	if polErr == nil || !strings.Contains(polErr.Error(), ErrFederatedPolicyRequired.Error()) {
		t.Fatalf("expected ErrFederatedPolicyRequired from validateGrantPolicyLive, got %v", polErr)
	}
	// Public refresh burn must fail closed inside SQLite tx when federated policy rejects grant.
	if burned3, berr := st.BurnRefreshTokenAuthorized("jti-r9-2", "cli-r9-jwt", "t1", "route1", "mcp:tools offline_access"); berr == nil || burned3 {
		t.Fatalf("expected BurnRefreshTokenAuthorized to reject non-federated grant under federated policy, got (%v, %v)", burned3, berr)
	}

	// OCL-R9-013: Corrupt allowed_subjects_json must fail with an integrity error, not silent empty allowlist.
	if _, err := db.Exec(`UPDATE authz_visitor_policies SET allowed_subjects_json='{corrupt' WHERE tenant_id='t1' AND route_id='route1'`); err != nil {
		t.Fatal(err)
	}
	if _, berr := st.BurnRefreshTokenAuthorized("jti-r9-3", "cli-r9-jwt", "t1", "route1", "mcp:tools offline_access"); berr == nil || !strings.Contains(berr.Error(), "corrupt stored visitor policy") {
		t.Fatalf("expected corrupt JSON integrity error, got %v", berr)
	}
}

func TestAuditR10011_StoredCredentialDecodersAndConcurrentAuthorityRevocation(t *testing.T) {
	db := openTestDB(t)
	db.SetMaxOpenConns(1)
	applySchema(t, db)
	st := NewSQLStore(db)
	now := time.Now().UTC()

	if err := st.RegisterClient(Client{
		ID:           "cli-r10-dec",
		Tenant:       "t1",
		Route:        "route1",
		ClientMode:   "confidential",
		RedirectURIs: []string{"https://app.example.test/cb"},
		CreatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGrant(Grant{ClientID: "cli-r10-dec", Tenant: "t1", Route: "route1", Status: GrantActive}); err != nil {
		t.Fatal(err)
	}

	// 1. OCL-R10-011: Corrupt opaque refresh timestamps and inverted ordering fail closed in Get/Rotate/Extend.
	if err := st.CreateOpaqueRefresh(OpaqueRefresh{
		TokenHash:         "hash-r10-bad-ts",
		ClientID:          "cli-r10-dec",
		Tenant:            "t1",
		Route:             "route1",
		Scope:             "mcp:tools",
		ExpiresAt:         now.Add(time.Hour),
		AbsoluteExpiresAt: now.Add(24 * time.Hour),
		LastUsedAt:        now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE authz_opaque_refresh SET expires_at='not-a-timestamp' WHERE token_hash='hash-r10-bad-ts'`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetOpaqueRefresh("hash-r10-bad-ts", "cli-r10-dec", "t1", "route1"); err == nil || !strings.Contains(err.Error(), "corrupt opaque refresh") {
		t.Fatalf("expected GetOpaqueRefresh corrupt error, got %v", err)
	}
	if _, err := st.RotateOpaqueRefresh("hash-r10-bad-ts", "hash-r10-next", "cli-r10-dec", "t1", "route1", "mcp:tools", now, time.Hour); err == nil || !strings.Contains(err.Error(), "corrupt opaque refresh") {
		t.Fatalf("expected RotateOpaqueRefresh corrupt error, got %v", err)
	}
	// Inverted timestamp ordering (expires_at > absolute_expires_at) must fail closed.
	if _, err := db.Exec(`UPDATE authz_opaque_refresh SET expires_at=?, absolute_expires_at=? WHERE token_hash='hash-r10-bad-ts'`,
		now.Add(48*time.Hour).Format(time.RFC3339Nano), now.Add(24*time.Hour).Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetOpaqueRefresh("hash-r10-bad-ts", "cli-r10-dec", "t1", "route1"); err == nil || !strings.Contains(err.Error(), "timestamp ordering") {
		t.Fatalf("expected GetOpaqueRefresh ordering error, got %v", err)
	}

	// 2. OCL-R10-011: Corrupt authorization code expiry fails closed in PeekCode, ConsumeCode, ConsumeCodeWithOpaqueRefresh.
	if err := st.CreateCode(Code{
		Code:            "code-r10-bad",
		ClientID:        "cli-r10-dec",
		Tenant:          "t1",
		Route:           "route1",
		RedirectURI:     "https://app.example.test/cb",
		Challenge:       "ch",
		ChallengeMethod: "S256",
		Scope:           "mcp:tools",
		ExpiresAt:       now.Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE authz_codes SET expires_at='garbage-time' WHERE code='code-r10-bad'`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PeekCode("code-r10-bad", "cli-r10-dec", "t1", "route1"); err == nil || !strings.Contains(err.Error(), "corrupt authorization code") {
		t.Fatalf("expected PeekCode corrupt error, got %v", err)
	}
	if _, err := st.ConsumeCode("code-r10-bad", "cli-r10-dec", "t1", "route1"); err == nil || !strings.Contains(err.Error(), "corrupt authorization code") {
		t.Fatalf("expected ConsumeCode corrupt error, got %v", err)
	}
	if _, err := st.ConsumeCodeWithOpaqueRefresh("code-r10-bad", "cli-r10-dec", "t1", "route1", nil); err == nil || !strings.Contains(err.Error(), "corrupt authorization code") {
		t.Fatalf("expected ConsumeCodeWithOpaqueRefresh corrupt error, got %v", err)
	}

	// 3. OCL-R9-011 / Round 10: Concurrent authority revocation racing credential issuance.
	// Run concurrent grant revocation vs BurnRefreshTokenAuthorized and verify
	// that once revocation completes, zero subsequent burns succeed AND at most
	// one concurrent caller can ever burn a given jti.
	if err := st.RegisterClient(Client{
		ID:           "cli-r10-race",
		Tenant:       "t1",
		Route:        "route-race",
		ClientMode:   "public",
		RedirectURIs: []string{"https://app.example.test/cb"},
		CreatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGrant(Grant{ClientID: "cli-r10-race", Tenant: "t1", Route: "route-race", Status: GrantActive}); err != nil {
		t.Fatal(err)
	}
	const workers = 12
	results := make(chan bool, workers)
	startCh := make(chan struct{})
	for i := 0; i < workers; i++ {
		go func() {
			<-startCh
			burned, berr := st.BurnRefreshTokenAuthorized("jti-r10-shared-race", "cli-r10-race", "t1", "route-race", "mcp:tools offline_access")
			results <- (berr == nil && burned)
		}()
	}
	revokeDone := make(chan error, 1)
	go func() {
		<-startCh
		revokeDone <- st.RevokeGrant("cli-r10-race", "t1", "route-race")
	}()
	close(startCh)
	wins := 0
	for i := 0; i < workers; i++ {
		if <-results {
			wins++
		}
	}
	if err := <-revokeDone; err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	if wins > 1 {
		t.Fatalf("expected at most 1 burn winner under concurrency, got %d", wins)
	}
	// After revocation has committed, no further public refresh burn may succeed.
	if burnedAfter, errAfter := st.BurnRefreshTokenAuthorized("jti-r10-post-revoke", "cli-r10-race", "t1", "route-race", "mcp:tools offline_access"); errAfter == nil || burnedAfter {
		t.Fatalf("expected BurnRefreshTokenAuthorized to fail after grant revocation, got (%v, %v)", burnedAfter, errAfter)
	}
}

func TestAuditR11_ManagementWriteScopeBoundary(t *testing.T) {
	iss, err := NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	st := NewMemStore()
	now := time.Now().UTC()

	// Ordinary MCP server: must NOT advertise or grant ocliv:write / ocliv:read.
	ordinary := NewServer(iss, st, "t1", "route-ordinary", "https://edge.test/r/route-ordinary/mcp", "https://edge.test/r/route-ordinary/oauth")
	if meta := ordinary.AuthorizationServerMetadata(); meta != nil {
		scopes, _ := meta["scopes_supported"].([]string)
		for _, sc := range scopes {
			if sc == "ocliv:write" || sc == "ocliv:read" {
				t.Fatalf("ordinary MCP route advertised management scope %q: %v", sc, scopes)
			}
		}
	}
	if _, err := ordinary.normalizeGrantedScopes("mcp:tools ocliv:write"); err == nil {
		t.Fatal("ordinary MCP route accepted ocliv:write")
	}
	if _, err := ordinary.normalizeGrantedScopes("ocliv:read"); err == nil {
		t.Fatal("ordinary MCP route accepted ocliv:read")
	}

	// Management publication server with durable PublicationAuthorityPolicy:
	// advertises and grants ocliv:write ONLY when explicitly requested, while
	// keeping empty default scope least-privileged (no ocliv:write by default).
	if _, err := st.SetPublicationPolicy(PublicationAuthorityPolicy{
		TenantID:      "t1",
		RouteID:       "route-mgmt",
		Purpose:       PurposeManagement,
		AllowedScopes: []string{"mcp:tools", "ocliv:read", "ocliv:write", "offline_access"},
	}); err != nil {
		t.Fatal(err)
	}
	mgmt := NewServer(iss, st, "t1", "route-mgmt", "https://edge.test/r/route-mgmt/mcp", "https://edge.test/r/route-mgmt/oauth")
	if def, err := mgmt.normalizeGrantedScopes(""); err != nil || hasScope(def, "ocliv:write") {
		t.Fatalf("management default scope must not implicitly include ocliv:write, got (%q, %v)", def, err)
	}
	granted, err := mgmt.normalizeGrantedScopes("mcp:tools ocliv:write offline_access")
	if err != nil || !hasScope(granted, "ocliv:write") || !hasScope(granted, "offline_access") {
		t.Fatalf("management route rejected explicit ocliv:write: (%q, %v)", granted, err)
	}

	// Authorizer must admit management-scoped tokens (ocliv:write / ocliv:read)
	// when both durable publication policy and client grant authorize them,
	// and still reject tokens lacking any tool or management scope.
	if err := st.RegisterClient(Client{
		ID:           "cli-mgmt-write",
		Tenant:       "t1",
		Route:        "route-mgmt",
		ClientMode:   "public",
		RedirectURIs: []string{"https://app.example.test/cb"},
		CreatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGrant(Grant{
		ClientID:      "cli-mgmt-write",
		Tenant:        "t1",
		Route:         "route-mgmt",
		Status:        GrantActive,
		AllowedScopes: []string{"mcp:tools", "ocliv:read", "ocliv:write", "offline_access"},
	}); err != nil {
		t.Fatal(err)
	}
	authzr := NewAuthorizer(iss, st)
	writeTok, err := iss.Mint(TokenClaims{
		Issuer:   mgmt.IssuerURL,
		Subject:  "cli-mgmt-write",
		Audience: mgmt.RouteURL,
		Tenant:   "t1",
		Route:    "route-mgmt",
		Scope:    "ocliv:write offline_access",
		Expiry:   now.Add(time.Hour).Unix(),
		ID:       "jti-mgmt-write-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	reqWrite := httptest.NewRequest(http.MethodPost, mgmt.RouteURL, nil)
	reqWrite.Header.Set("Authorization", "Bearer "+writeTok)
	claims, err := authzr.AuthorizeClaims(reqWrite, mgmt.RouteURL, mgmt.IssuerURL, "t1", "route-mgmt")
	if err != nil {
		t.Fatalf("expected management-scoped token to verify, got %v", err)
	}
	if !hasScope(claims.Scope, "ocliv:write") {
		t.Fatalf("expected verified claims to carry ocliv:write, got %q", claims.Scope)
	}
	emptyScopeTok, err := iss.Mint(TokenClaims{
		Issuer:   mgmt.IssuerURL,
		Subject:  "cli-mgmt-write",
		Audience: mgmt.RouteURL,
		Tenant:   "t1",
		Route:    "route-mgmt",
		Scope:    "offline_access",
		Expiry:   now.Add(time.Hour).Unix(),
		ID:       "jti-mgmt-empty-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	reqEmpty := httptest.NewRequest(http.MethodPost, mgmt.RouteURL, nil)
	reqEmpty.Header.Set("Authorization", "Bearer "+emptyScopeTok)
	if _, err := authzr.AuthorizeClaims(reqEmpty, mgmt.RouteURL, mgmt.IssuerURL, "t1", "route-mgmt"); err == nil {
		t.Fatal("expected token with only offline_access to be rejected")
	}
}
