package authz

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/store"
)

func pkcePair(verifier string) (string, string) {
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// TestAuditR13_EndToEndManagementScopeAuthorityAndNegativeBoundaries verifies
// OCL-R13-001, OCL-R13-002, and OCL-R13-003 end-to-end over SQLite Schema V25:
// durable PublicationAuthorityPolicy, client-specific Grant.AllowedScopes,
// consent approval, code exchange, refresh rotation, resource admission,
// privilege-escalation denial, and post-downgrade revocation.
func TestAuditR13_EndToEndManagementScopeAuthorityAndNegativeBoundaries(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "relay.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer db.Close()

	st := NewSQLStore(db.SQL())
	iss, err := st.LoadIssuer()
	if err != nil {
		t.Fatalf("LoadIssuer: %v", err)
	}

	const (
		tenant   = "tenant-r13"
		routeID  = "route-r13-mgmt"
		routeURL = "https://edge.test/r/route-r13-mgmt/mcp"
		issURL   = "https://edge.test/r/route-r13-mgmt/oauth"
		redirURI = "https://client.example.test/cb"
	)

	srv := NewServer(iss, st, tenant, routeID, routeURL, issURL)
	authzr := NewAuthorizer(iss, st)

	// 1. Default policy (no durable row): ordinary MCP only; ocliv:write rejected.
	if _, err := srv.normalizeGrantedScopes("mcp:tools ocliv:write"); err == nil {
		t.Fatal("default publication policy accepted ocliv:write")
	}

	// Reject invalid policy trying to add ocliv:write on purpose=mcp.
	if _, err := st.SetPublicationPolicy(PublicationAuthorityPolicy{
		TenantID:      tenant,
		RouteID:       routeID,
		Purpose:       PurposeMCP,
		AllowedScopes: []string{"mcp:tools", "ocliv:write"},
	}); err == nil {
		t.Fatal("SetPublicationPolicy allowed ocliv:write on PurposeMCP")
	}

	// 2. Explicitly designate durable management publication policy.
	savedPol, err := st.SetPublicationPolicy(PublicationAuthorityPolicy{
		TenantID:      tenant,
		RouteID:       routeID,
		Purpose:       PurposeManagement,
		AllowedScopes: []string{"mcp:tools", "ocliv:read", "ocliv:write", "offline_access"},
	})
	if err != nil || savedPol.Revision != 1 || !savedPol.AllowsManagementWrite() {
		t.Fatalf("SetPublicationPolicy failed: pol=%+v err=%v", savedPol, err)
	}

	// Helper to register a public client via ServeRegister.
	registerClient := func(name string) string {
		t.Helper()
		body, _ := json.Marshal(map[string]any{
			"client_name":   name,
			"redirect_uris": []string{redirURI},
		})
		req := httptest.NewRequest(http.MethodPost, issURL+"/register", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeRegister(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("register %s: status=%d body=%s", name, rec.Code, rec.Body.String())
		}
		var out struct {
			ClientID string `json:"client_id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.ClientID == "" {
			t.Fatalf("register %s decode: %v (%s)", name, err, rec.Body.String())
		}
		return out.ClientID
	}

	// 3. Positive E2E flow: registration -> /authorize -> operator consent approval ->
	//    /consent/complete -> /token (code exchange) -> AuthorizeClaims -> /token (refresh).
	mgmtClientID := registerClient("Management Operator Client")
	verifier, challenge := pkcePair("r13-e2e-verifier-0123456789abcdefghijklmnopqrstuvwxyz")
	authzQ := url.Values{
		"response_type":         {"code"},
		"client_id":             {mgmtClientID},
		"redirect_uri":          {redirURI},
		"scope":                 {"mcp:tools ocliv:write offline_access"},
		"resource":              {routeURL},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st-mgmt-1"},
	}
	reqAuth := httptest.NewRequest(http.MethodGet, issURL+"/authorize?"+authzQ.Encode(), nil)
	recAuth := httptest.NewRecorder()
	srv.ServeAuthorize(recAuth, reqAuth)
	if recAuth.Code != http.StatusOK {
		t.Fatalf("expected consent page 200, got %d: %s", recAuth.Code, recAuth.Body.String())
	}

	pending, err := st.ListPendingConsents(tenant, routeID)
	if err != nil || len(pending) != 1 {
		t.Fatalf("ListPendingConsents = (%d, %v), want 1", len(pending), err)
	}
	if !hasScope(pending[0].Scope, "ocliv:write") {
		t.Fatalf("pending consent lost ocliv:write scope: %q", pending[0].Scope)
	}
	if _, err := st.DecideConsentTransaction(pending[0].Challenge, tenant, routeID, "key-operator-1", true); err != nil {
		t.Fatalf("DecideConsentTransaction approve: %v", err)
	}

	compForm := url.Values{"challenge": {pending[0].Challenge}}
	reqComp := httptest.NewRequest(http.MethodPost, issURL+"/consent/complete", strings.NewReader(compForm.Encode()))
	reqComp.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, ck := range recAuth.Result().Cookies() {
		reqComp.AddCookie(ck)
	}
	recComp := httptest.NewRecorder()
	srv.ServeConsentComplete(recComp, reqComp)
	if recComp.Code != http.StatusSeeOther {
		t.Fatalf("ServeConsentComplete status=%d body=%s", recComp.Code, recComp.Body.String())
	}
	loc, err := url.Parse(recComp.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	codeStr := loc.Query().Get("code")
	if codeStr == "" {
		t.Fatalf("expected code in redirect, got %s", loc.String())
	}

	// Code exchange -> access + refresh token with ocliv:write.
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeStr},
		"redirect_uri":  {redirURI},
		"client_id":     {mgmtClientID},
		"code_verifier": {verifier},
		"resource":      {routeURL},
	}
	reqTok := httptest.NewRequest(http.MethodPost, issURL+"/token", strings.NewReader(tokForm.Encode()))
	reqTok.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recTok := httptest.NewRecorder()
	srv.ServeToken(recTok, reqTok)
	if recTok.Code != http.StatusOK {
		t.Fatalf("code exchange status=%d body=%s", recTok.Code, recTok.Body.String())
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
	}
	if err := json.Unmarshal(recTok.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("decode token resp: %v", err)
	}
	if !hasScope(tokResp.Scope, "ocliv:write") || tokResp.RefreshToken == "" {
		t.Fatalf("expected ocliv:write + refresh_token, got %+v", tokResp)
	}

	// Resource admission succeeds while policy & grant authorize ocliv:write.
	reqRes := httptest.NewRequest(http.MethodPost, routeURL, nil)
	reqRes.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	if claims, err := authzr.AuthorizeClaims(reqRes, routeURL, issURL, tenant, routeID); err != nil || !hasScope(claims.Scope, "ocliv:write") {
		t.Fatalf("AuthorizeClaims failed: claims=%+v err=%v", claims, err)
	}

	// Refresh rotation succeeds while policy & grant still authorize ocliv:write.
	refForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
		"client_id":     {mgmtClientID},
		"resource":      {routeURL},
	}
	reqRef := httptest.NewRequest(http.MethodPost, issURL+"/token", strings.NewReader(refForm.Encode()))
	reqRef.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recRef := httptest.NewRecorder()
	srv.ServeToken(recRef, reqRef)
	if recRef.Code != http.StatusOK {
		t.Fatalf("refresh status=%d body=%s", recRef.Code, recRef.Body.String())
	}
	var refResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(recRef.Body.Bytes(), &refResp)

	// 4. NEGATIVE TEST: Direct-approved read-only client tries to escalate to ocliv:write.
	readClientID := registerClient("Read-Only Direct Client")
	if err := st.ApproveGrantDirect(readClientID, tenant, routeID); err != nil {
		t.Fatalf("ApproveGrantDirect: %v", err)
	}
	_, chRead := pkcePair("r13-read-verifier-0123456789abcdefghijklmnopqrstuvwxyz")
	escQ := url.Values{
		"response_type":         {"code"},
		"client_id":             {readClientID},
		"redirect_uri":          {redirURI},
		"scope":                 {"mcp:tools ocliv:write"},
		"resource":              {routeURL},
		"code_challenge":        {chRead},
		"code_challenge_method": {"S256"},
		"state":                 {"st-esc"},
	}
	reqEsc := httptest.NewRequest(http.MethodGet, issURL+"/authorize?"+escQ.Encode(), nil)
	recEsc := httptest.NewRecorder()
	srv.ServeAuthorize(recEsc, reqEsc)
	if recEsc.Code != http.StatusFound {
		t.Fatalf("expected redirect error for escalation, got %d", recEsc.Code)
	}
	escLoc, _ := url.Parse(recEsc.Header().Get("Location"))
	if escLoc.Query().Get("error") != "access_denied" || escLoc.Query().Get("code") != "" {
		t.Fatalf("read-only direct client escalated to ocliv:write! redirect=%s", escLoc.String())
	}

	// 5. NEGATIVE TEST: Operator downgrades client grant allowed_scopes (removes ocliv:write).
	//    Both existing access token AND existing refresh token MUST fail closed.
	if _, err := st.SetGrantAllowedScopes(mgmtClientID, tenant, routeID, []string{"mcp:tools", "offline_access"}); err != nil {
		t.Fatalf("SetGrantAllowedScopes downgrade: %v", err)
	}
	reqDowngraded := httptest.NewRequest(http.MethodPost, routeURL, nil)
	reqDowngraded.Header.Set("Authorization", "Bearer "+refResp.AccessToken)
	if _, err := authzr.AuthorizeClaims(reqDowngraded, routeURL, issURL, tenant, routeID); err == nil {
		t.Fatal("access token with ocliv:write survived grant scope downgrade")
	}
	refAfterGrantDown := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refResp.RefreshToken},
		"client_id":     {mgmtClientID},
		"resource":      {routeURL},
	}
	reqRefDown := httptest.NewRequest(http.MethodPost, issURL+"/token", strings.NewReader(refAfterGrantDown.Encode()))
	reqRefDown.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recRefDown := httptest.NewRecorder()
	srv.ServeToken(recRefDown, reqRefDown)
	if recRefDown.Code != http.StatusBadRequest {
		t.Fatalf("refresh token retained ocliv:write after grant downgrade: status=%d body=%s", recRefDown.Code, recRefDown.Body.String())
	}

	// 6. NEGATIVE TEST: Re-grant write to client, then downgrade PublicationAuthorityPolicy
	//    to PurposeMCP -> access token and ValidateLivePrincipalWithScopes MUST fail closed.
	if _, err := st.SetGrantAllowedScopes(mgmtClientID, tenant, routeID, []string{"mcp:tools", "ocliv:write", "offline_access"}); err != nil {
		t.Fatalf("re-grant write: %v", err)
	}
	if _, err := st.SetPublicationPolicy(PublicationAuthorityPolicy{
		TenantID:      tenant,
		RouteID:       routeID,
		Purpose:       PurposeMCP,
		AllowedScopes: []string{"mcp:tools", "offline_access"},
	}); err != nil {
		t.Fatalf("downgrade publication policy: %v", err)
	}
	if err := ValidateLivePrincipalWithScopes(st, mgmtClientID, tenant, routeID, "jti-any", "mcp:tools ocliv:write"); err == nil {
		t.Fatal("ValidateLivePrincipalWithScopes admitted ocliv:write after publication policy removed it")
	}

	// 7. Conservative migration check: a newly created grant with no explicit
	//    AllowedScopes defaults to mcp:tools + offline_access, NEVER ocliv:write.
	legacyClientID := registerClient("Legacy Client")
	g, err := st.GetGrant(legacyClientID, tenant, routeID)
	if err != nil {
		t.Fatalf("GetGrant legacy: %v", err)
	}
	if ok, _ := ScopeSubset([]string{"ocliv:write"}, g.EffectiveAllowedScopes()); ok {
		t.Fatalf("default grant unexpectedly included ocliv:write: %v", g.EffectiveAllowedScopes())
	}
	_ = time.Now()
}
