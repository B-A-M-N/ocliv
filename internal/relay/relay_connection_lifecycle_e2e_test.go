package relay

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

	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/store"
)

// TestFullPublicationToConnectionLifecycleQualification independently qualifies:
//  1. Delayed initial connection (expired unredeemed capability -> 410) + owner reauthorization.
//  2. Interrupted registration (provisional DCR retry) & failed PKCE not spending enrollment.
//  3. Token expiration + stable post-redemption rediscovery + refresh rotation.
//  4. Relay restart (close & reopen SQLite DB) preserving identity, admission, and refresh.
//  5. Immediate revocation invalidating bearer admission, refresh, and discovery.
func TestFullPublicationToConnectionLifecycleQualification(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "ocliv.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	tenant, routeID, ownerKey := "t-life", "rt-life-1", "key-life12345678"
	_, _ = db.SQL().Exec(`INSERT INTO tenants(id, status, created_at) VALUES(?,?,?)`, tenant, "active", nowStr)
	_, _ = db.SQL().Exec(`INSERT INTO agent_keys(id, tenant_id, ed25519_public, status, created_at) VALUES(?,?,?,?,?)`, ownerKey, tenant, []byte("pub"), "active", nowStr)
	_, _ = db.SQL().Exec(
		`INSERT INTO mcp_publications(route_id, external_host, lease_id, profile, pub_name, tenant_id, owner_key_id, created_at, updated_at, verified_at, desired_enabled)
		 VALUES(?,?,NULL,?,?,?,?,?,?,?,1)`,
		routeID, "stage.example.org", "managed-oauth", "life", tenant, ownerKey, nowStr, nowStr, nowStr,
	)

	auth := authz.PublicationMutationAuthority{TenantID: tenant, RouteID: routeID, OwnerKeyID: ownerKey}
	baseRouteURL := "https://stage.example.org/r/" + routeID + "/mcp"
	baseIssuerURL := "https://stage.example.org/r/" + routeID + "/oauth"

	openAuthz := func(d *store.DB, rawCap string) (*authz.SQLStore, *authz.Server, *authz.Authorizer) {
		st := authz.NewSQLStore(d.SQL())
		iss, ierr := st.LoadIssuer()
		if ierr != nil {
			t.Fatalf("LoadIssuer: %v", ierr)
		}
		connID := authz.ResolveConnectionIdentity(nil, baseRouteURL, baseIssuerURL, rawCap)
		srv := authz.NewServer(iss, st, tenant, routeID, connID.ResourceURL, connID.IssuerURL)
		srv.EnrollmentCap = rawCap
		return st, srv, authz.NewAuthorizer(iss, st)
	}

	// 1. Delayed initial connection: expired unredeemed capability fails closed (410).
	expID, expCap, expHash, _ := authz.MintEnrollmentCapability()
	st, expSrv, _ := openAuthz(db, expCap)
	if err := st.CreateEnrollmentAuthorized(auth, authz.Enrollment{
		ID: expID, CapHash: expHash, Label: "ChatGPT", AllowedScopes: []string{"mcp:tools", "offline_access"},
		CreatedAt: now.Add(-20 * time.Minute), ExpiresAt: now.Add(-5 * time.Minute),
	}); err != nil {
		t.Fatalf("create expired enrollment: %v", err)
	}
	if _, code := expSrv.EnrollmentProtectedResourceMetadata(expCap); code != http.StatusGone {
		t.Fatalf("expired unredeemed PRM = %d, want 410", code)
	}
	// Owner reauthorization revokes expired invitation and issues fresh capability.
	if _, err := st.RevokeEnrollmentAuthorized(auth, expID, now); err != nil {
		t.Fatalf("revoke expired enrollment: %v", err)
	}
	enrID, rawCap, capHash, _ := authz.MintEnrollmentCapability()
	if err := st.CreateEnrollmentAuthorized(auth, authz.Enrollment{
		ID: enrID, CapHash: capHash, Label: "ChatGPT", AllowedScopes: []string{"mcp:tools", "offline_access"},
		CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
	}); err != nil {
		t.Fatalf("create replacement enrollment: %v", err)
	}
	_, srv, authorizer := openAuthz(db, rawCap)
	srv.TokenTTL = 3 * time.Second // short TTL to exercise expiration + refresh

	// 2. Interrupted registration (provisional DCR retry) & failed PKCE not spending enrollment.
	dcrBody := []byte(`{"client_name":"ChatGPT","redirect_uris":["https://chatgpt.com/connector_platform_oauth_redirect"],"token_endpoint_auth_method":"none"}`)
	doDCR := func() string {
		rec := httptest.NewRecorder()
		srv.ServeEnrollmentRegister(rec, httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(dcrBody)), rawCap)
		if rec.Code != http.StatusCreated {
			t.Fatalf("DCR = %d (%s)", rec.Code, rec.Body.String())
		}
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return m["client_id"].(string)
	}
	_ = doDCR() // lost registration response #1
	winCID := doDCR()

	verifier := "lifecycle-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	doAuth := func(stVal string) string {
		q := url.Values{
			"client_id": {winCID}, "redirect_uri": {"https://chatgpt.com/connector_platform_oauth_redirect"},
			"response_type": {"code"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
			"state": {stVal}, "resource": {srv.RouteURL},
		}
		rec := httptest.NewRecorder()
		srv.ServeEnrollmentAuthorize(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil), rawCap)
		if rec.Code != http.StatusFound {
			t.Fatalf("authorize = %d (%s)", rec.Code, rec.Body.String())
		}
		loc, _ := url.Parse(rec.Header().Get("Location"))
		return loc.Query().Get("code")
	}
	badCode := doAuth("st-bad")
	goodCode := doAuth("st-good")

	// Failed PKCE does NOT spend enrollment.
	badForm := url.Values{
		"grant_type": {"authorization_code"}, "code": {badCode}, "redirect_uri": {"https://chatgpt.com/connector_platform_oauth_redirect"},
		"client_id": {winCID}, "code_verifier": {"wrong-verifier-0123456789abcdefghijklmnopqrstuvwxyz"}, "resource": {srv.RouteURL},
	}
	badReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(badForm.Encode()))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badRec := httptest.NewRecorder()
	srv.ServeToken(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("bad PKCE = %d, want 400", badRec.Code)
	}

	// Valid code exchange settles enrollment atomically.
	goodForm := url.Values{
		"grant_type": {"authorization_code"}, "code": {goodCode}, "redirect_uri": {"https://chatgpt.com/connector_platform_oauth_redirect"},
		"client_id": {winCID}, "code_verifier": {verifier}, "resource": {srv.RouteURL},
	}
	goodReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(goodForm.Encode()))
	goodReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	goodRec := httptest.NewRecorder()
	srv.ServeToken(goodRec, goodReq)
	if goodRec.Code != http.StatusOK {
		t.Fatalf("code exchange = %d (%s)", goodRec.Code, goodRec.Body.String())
	}
	var tokResp map[string]any
	_ = json.Unmarshal(goodRec.Body.Bytes(), &tokResp)
	access1 := tokResp["access_token"].(string)
	rtok1 := tokResp["refresh_token"].(string)

	// Bearer admission succeeds immediately with exact ConnectionIdentity.
	probeReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	probeReq.Header.Set("Authorization", "Bearer "+access1)
	if _, err := authorizer.AuthorizeClaims(probeReq, srv.RouteURL, srv.IssuerURL, tenant, routeID); err != nil {
		t.Fatalf("initial AuthorizeClaims failed: %v", err)
	}

	// 3. Token expiration + stable rediscovery + refresh rotation.
	time.Sleep(3500 * time.Millisecond)
	if _, err := authorizer.AuthorizeClaims(probeReq, srv.RouteURL, srv.IssuerURL, tenant, routeID); err == nil {
		t.Fatalf("expected expired access token to be rejected")
	}
	if prm, pcode := srv.EnrollmentProtectedResourceMetadata(rawCap); pcode != http.StatusOK || prm["resource"] != srv.RouteURL {
		t.Fatalf("rediscovery PRM after token expiry = %d %#v", pcode, prm)
	}

	// 4. Relay restart: close and reopen SQLite DB, verify rediscovery + refresh + bearer admission survive!
	_ = db.Close()
	db2, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen DB after simulated relay restart: %v", err)
	}
	defer db2.Close()
	st2, srv2, authz2 := openAuthz(db2, rawCap)

	if prm2, pcode2 := srv2.EnrollmentProtectedResourceMetadata(rawCap); pcode2 != http.StatusOK || prm2["resource"] != srv2.RouteURL {
		t.Fatalf("post-restart PRM = %d %#v", pcode2, prm2)
	}
	refForm := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rtok1}, "client_id": {winCID}, "resource": {srv2.RouteURL}}
	refReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(refForm.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refRec := httptest.NewRecorder()
	srv2.ServeToken(refRec, refReq)
	if refRec.Code != http.StatusOK {
		t.Fatalf("post-restart refresh = %d (%s)", refRec.Code, refRec.Body.String())
	}
	var refResp map[string]any
	_ = json.Unmarshal(refRec.Body.Bytes(), &refResp)
	access2 := refResp["access_token"].(string)
	rtok2 := refResp["refresh_token"].(string)

	probeReq2 := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	probeReq2.Header.Set("Authorization", "Bearer "+access2)
	if _, err := authz2.AuthorizeClaims(probeReq2, srv2.RouteURL, srv2.IssuerURL, tenant, routeID); err != nil {
		t.Fatalf("post-restart AuthorizeClaims failed: %v", err)
	}

	// 5. Revocation immediately blocks bearer admission, refresh, and discovery.
	if _, err := st2.RevokeEnrollmentAuthorized(auth, enrID, time.Now().UTC()); err != nil {
		t.Fatalf("RevokeEnrollmentAuthorized: %v", err)
	}
	if _, err := authz2.AuthorizeClaims(probeReq2, srv2.RouteURL, srv2.IssuerURL, tenant, routeID); err == nil {
		t.Fatalf("expected revoked connection bearer token to be rejected")
	}
	refForm2 := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rtok2}, "client_id": {winCID}, "resource": {srv2.RouteURL}}
	refReq2 := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(refForm2.Encode()))
	refReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refRec2 := httptest.NewRecorder()
	srv2.ServeToken(refRec2, refReq2)
	if refRec2.Code != http.StatusBadRequest {
		t.Fatalf("expected revoked refresh to return 400, got %d", refRec2.Code)
	}
	if _, pcode3 := srv2.EnrollmentProtectedResourceMetadata(rawCap); pcode3 != http.StatusGone {
		t.Fatalf("expected revoked PRM to return 410, got %d", pcode3)
	}
}
