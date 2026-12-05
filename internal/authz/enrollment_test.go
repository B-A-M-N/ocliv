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
	"sync"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/store"
)

func setupEnrollmentTestServer(t *testing.T) (*Server, *SQLStore, *store.DB, PublicationMutationAuthority) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "ocliv.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SQL().SetMaxOpenConns(1)

	tenant := "t-enroll"
	routeID := "rt-enroll-1"
	ownerKey := "key-owner12345678"
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.SQL().Exec(`INSERT INTO tenants(id, status, created_at) VALUES(?,?,?)`, tenant, "active", now); err != nil {
		t.Fatalf("insert tenant: %v", err)
	}
	if _, err := db.SQL().Exec(`INSERT INTO agent_keys(id, tenant_id, ed25519_public, status, created_at) VALUES(?,?,?,?,?)`, ownerKey, tenant, []byte("pub"), "active", now); err != nil {
		t.Fatalf("insert key: %v", err)
	}
	if _, err := db.SQL().Exec(
		`INSERT INTO mcp_publications(route_id, external_host, lease_id, profile, pub_name, tenant_id, owner_key_id, created_at, updated_at, verified_at, desired_enabled)
		 VALUES(?,?,NULL,?,?,?,?,?,?,?,1)`,
		routeID, "stage.example.org", "managed-oauth", "demo", tenant, ownerKey, now, now, now,
	); err != nil {
		t.Fatalf("insert publication: %v", err)
	}

	st := NewSQLStore(db.SQL())
	issuer, err := st.LoadIssuer()
	if err != nil {
		t.Fatalf("LoadIssuer: %v", err)
	}
	routeURL := "https://stage.example.org/r/" + routeID + "/mcp"
	issuerURL := "https://stage.example.org/r/" + routeID + "/oauth"
	srv := NewServer(issuer, st, tenant, routeID, routeURL, issuerURL)
	auth := PublicationMutationAuthority{TenantID: tenant, RouteID: routeID, OwnerKeyID: ownerKey}
	return srv, st, db, auth
}

func newConnScopedServer(base *Server, rawCap string) *Server {
	connID := ResolveConnectionIdentity(nil, base.RouteURL, base.IssuerURL, rawCap)
	s := NewServer(base.Issuer, base.Store, base.Tenant, base.RouteID, connID.ResourceURL, connID.IssuerURL)
	s.EnrollmentCap = rawCap
	return s
}

func testPKCE(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestCapabilityEnrollmentStableIdentityAndDeferredSettlement(t *testing.T) {
	baseSrv, st, _, auth := setupEnrollmentTestServer(t)

	id, rawCap, capHash, err := MintEnrollmentCapability()
	if err != nil {
		t.Fatalf("MintEnrollmentCapability: %v", err)
	}
	// OCL-ENR-004: redaction covers both literal and URL-encoded forms.
	if got := RedactEnrollmentCap("https://stage.example.org/r/rt/mcp/e/" + rawCap); strings.Contains(got, rawCap) || !strings.Contains(got, "[redacted]") {
		t.Fatalf("RedactEnrollmentCap literal failed: %q", got)
	}
	if got := RedactEnrollmentCap("resource=https%3A%2F%2Fstage.example.org%2Fr%2Frt%2Fmcp%2Fe%2F" + rawCap); strings.Contains(got, rawCap) {
		t.Fatalf("RedactEnrollmentCap encoded failed: %q", got)
	}
	// OCL-CLOSE-005: the capability PREFIX itself may arrive URL-encoded
	// (ecap%5F...) — that form must be redacted too, for any hex case.
	body := strings.TrimPrefix(rawCap, "ecap_")
	encodedCap := "%65%43%41%50%5F" + body // eCAP_ variant
	for _, form := range []string{"ecap%5F" + body, "ecap%5f" + body, encodedCap} {
		got := RedactEnrollmentCap("query=" + form)
		if strings.Contains(got, form) {
			t.Fatalf("RedactEnrollmentCap encoded-prefix failed for %q: %q", form, got)
		}
		if !strings.Contains(got, "[redacted]") {
			t.Fatalf("RedactEnrollmentCap encoded-prefix missing marker: %q", got)
		}
	}
	// Encoded body bytes (- and _ -> %2D/%5F) must also be consumed.
	encBody := strings.ReplaceAll(strings.ReplaceAll(body, "_", "%5F"), "-", "%2D")
	if got := RedactEnrollmentCap("u=https://x/e/ecap_" + encBody); strings.Contains(got, encBody) {
		t.Fatalf("RedactEnrollmentCap encoded body failed: %q", got)
	}
	// Short tokens below the confidence threshold are left intact (no
	// over-redaction of innocuous strings like "ecap_1").
	if got := RedactEnrollmentCap("x=ecap_abc"); got != "x=ecap_abc" {
		t.Fatalf("RedactEnrollmentCap over-redacted short token: %q", got)
	}

	// OCL-ENR-005: empty OwnerKeyID rejected.
	if err := st.CreateEnrollmentAuthorized(PublicationMutationAuthority{TenantID: auth.TenantID, RouteID: auth.RouteID}, Enrollment{
		ID: id, CapHash: capHash, AllowedScopes: []string{"mcp:tools"}, CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(5 * time.Minute),
	}); err == nil {
		t.Fatalf("expected error for empty OwnerKeyID")
	}

	now := time.Now().UTC()
	if err := st.CreateEnrollmentAuthorized(auth, Enrollment{
		ID:            id,
		CapHash:       capHash,
		Label:         "ChatGPT",
		AllowedScopes: []string{"mcp:tools", "offline_access"},
		CreatedAt:     now,
		ExpiresAt:     now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("CreateEnrollmentAuthorized: %v", err)
	}

	srv := newConnScopedServer(baseSrv, rawCap)
	wantRes := srv.RouteURL
	wantIss := srv.IssuerURL

	// 1. OCL-ENR-001: PRM & AS metadata advertise one canonical stable ConnectionIdentity.
	prm, pst := srv.EnrollmentProtectedResourceMetadata(rawCap)
	if pst != http.StatusOK || prm["resource"] != wantRes {
		t.Fatalf("PRM = %d %#v, want resource=%q", pst, prm, wantRes)
	}
	asMeta, ast := srv.EnrollmentAuthorizationServerMetadata(rawCap)
	if ast != http.StatusOK || asMeta["issuer"] != wantIss || asMeta["token_endpoint"] != wantIss+"/token" {
		t.Fatalf("AS meta = %d %#v, want issuer=%q token=%q", ast, asMeta, wantIss, wantIss+"/token")
	}

	// 2. OCL-ENR-002: Provisional DCR retry tolerance — two provisional clients can register before settlement.
	regBody := []byte(`{"client_name":"ChatGPT","redirect_uris":["https://chatgpt.com/connector_platform_oauth_redirect"],"token_endpoint_auth_method":"none"}`)
	regClient := func() string {
		rec := httptest.NewRecorder()
		srv.ServeEnrollmentRegister(rec, httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(regBody)), rawCap)
		if rec.Code != http.StatusCreated {
			t.Fatalf("provisional DCR status = %d, want 201 (%s)", rec.Code, rec.Body.String())
		}
		var resp map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		return resp["client_id"].(string)
	}
	cid1 := regClient()
	cid2 := regClient()

	// 3. Both provisional candidates prepare PKCE-bound auth codes (lost redirect / retry safe).
	v1 := "verifier-one-abcdefghijklmnopqrstuvwxyz0123456789"
	v2 := "verifier-two-abcdefghijklmnopqrstuvwxyz0123456789"
	prepCode := func(cid, ver, stVal string) string {
		q := url.Values{
			"client_id":             {cid},
			"redirect_uri":          {"https://chatgpt.com/connector_platform_oauth_redirect"},
			"response_type":         {"code"},
			"code_challenge":        {testPKCE(ver)},
			"code_challenge_method": {"S256"},
			"state":                 {stVal},
			"resource":              {wantRes},
		}
		rec := httptest.NewRecorder()
		srv.ServeEnrollmentAuthorize(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil), rawCap)
		if rec.Code != http.StatusFound {
			t.Fatalf("authorize status = %d, want 302 (%s)", rec.Code, rec.Body.String())
		}
		loc, _ := url.Parse(rec.Header().Get("Location"))
		if loc.Query().Get("iss") != wantIss {
			t.Fatalf("authorize iss = %q, want %q", loc.Query().Get("iss"), wantIss)
		}
		return loc.Query().Get("code")
	}
	code1Bad := prepCode(cid1, v1, "st1-bad")
	code1 := prepCode(cid1, v1, "st1")
	code2 := prepCode(cid2, v2, "st2")

	// 4. Failed code exchange (wrong PKCE) does NOT spend enrollment!
	badForm := url.Values{
		"grant_type": {"authorization_code"}, "code": {code1Bad},
		"redirect_uri": {"https://chatgpt.com/connector_platform_oauth_redirect"},
		"client_id":    {cid1}, "code_verifier": {"wrong_verifier_0123456789012345678901234567890123"},
		"resource": {wantRes},
	}
	badRec := httptest.NewRecorder()
	badReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(badForm.Encode()))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	srv.ServeToken(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("bad PKCE status = %d, want 400", badRec.Code)
	}

	// 5. Competing code-exchange race: EXACTLY ONE winner settles the enrollment!
	var wg sync.WaitGroup
	results := make([]int, 2)
	bodies := make([][]byte, 2)
	exchange := func(idx int, cid, code, ver string) {
		defer wg.Done()
		form := url.Values{
			"grant_type": {"authorization_code"}, "code": {code},
			"redirect_uri": {"https://chatgpt.com/connector_platform_oauth_redirect"},
			"client_id":    {cid}, "code_verifier": {ver}, "resource": {wantRes},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.ServeToken(rec, req)
		results[idx] = rec.Code
		bodies[idx] = rec.Body.Bytes()
	}
	wg.Add(2)
	go exchange(0, cid1, code1, v1)
	go exchange(1, cid2, code2, v2)
	wg.Wait()

	winners, losers := 0, 0
	var winCID, winBody string
	var loseCID string
	for i, code := range results {
		if code == http.StatusOK {
			winners++
			winBody = string(bodies[i])
			if i == 0 {
				winCID, loseCID = cid1, cid2
			} else {
				winCID, loseCID = cid2, cid1
			}
		} else if code == http.StatusBadRequest {
			losers++
		}
	}
	if winners != 1 || losers != 1 {
		t.Fatalf("competing code exchange: results=%v (want exactly one 200 and one 400)", results)
	}

	// 6. Verify winning token carries EXACT ConnectionIdentity (iss == wantIss, aud == wantRes) AND loser was revoked!
	var tokResp map[string]any
	_ = json.Unmarshal([]byte(winBody), &tokResp)
	accessTok, _ := tokResp["access_token"].(string)
	rtok, _ := tokResp["refresh_token"].(string)
	claims, err := baseSrv.Issuer.Verify(accessTok)
	if err != nil {
		t.Fatalf("verify winning access token: %v", err)
	}
	if claims.Issuer != wantIss || !claims.ValidateAudience(wantRes) || claims.Subject != winCID {
		t.Fatalf("token claims mismatch: iss=%q aud=%v sub=%q (want iss=%q aud=%q sub=%q)", claims.Issuer, claims.Audience, claims.Subject, wantIss, wantRes, winCID)
	}
	loseClient, err := st.GetClient(loseCID)
	if err != nil || loseClient.RevokedAt == nil {
		t.Fatalf("competing provisional client %q should be revoked after settlement", loseCID)
	}

	// 7. OCL-ENR-001: Discovery STAYS ALIVE with stable identity after redemption, while DCR & /authorize reject reuse!
	if prm2, st2 := srv.EnrollmentProtectedResourceMetadata(rawCap); st2 != http.StatusOK || prm2["resource"] != wantRes {
		t.Fatalf("post-redeem PRM should stay 200 with stable resource, got %d %#v", st2, prm2)
	}
	if as2, st2 := srv.EnrollmentAuthorizationServerMetadata(rawCap); st2 != http.StatusOK || as2["issuer"] != wantIss {
		t.Fatalf("post-redeem AS meta should stay 200 with stable issuer, got %d %#v", st2, as2)
	}
	postDCR := httptest.NewRecorder()
	srv.ServeEnrollmentRegister(postDCR, httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(regBody)), rawCap)
	if postDCR.Code != http.StatusGone {
		t.Fatalf("post-redeem DCR should fail closed with 410, got %d", postDCR.Code)
	}

	// 8. Refresh rotation succeeds using the exact same ConnectionIdentity!
	refForm := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rtok}, "client_id": {winCID}, "resource": {wantRes}}
	refReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(refForm.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refRec := httptest.NewRecorder()
	srv.ServeToken(refRec, refReq)
	if refRec.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, want 200 (%s)", refRec.Code, refRec.Body.String())
	}

	// 9. Revoking enrollment revokes discovery (410), winning client, grant, and active resource binding!
	revRes, err := st.RevokeEnrollmentAuthorized(auth, id, time.Now().UTC())
	if err != nil || revRes.ClientID != winCID || !revRes.RevokedClient || !revRes.RevokedGrant {
		t.Fatalf("RevokeEnrollmentAuthorized = %#v, %v", revRes, err)
	}
	if _, st3 := srv.EnrollmentProtectedResourceMetadata(rawCap); st3 != http.StatusGone {
		t.Fatalf("revoked PRM should return 410, got %d", st3)
	}
	if ok, _ := st.HasActiveEnrolledResource(winCID, auth.TenantID, auth.RouteID, capHash); ok {
		t.Fatalf("revoked enrollment should not have active resource binding")
	}
}

func TestCapabilityEnrollmentAuthorityRevocationAndScopePruning(t *testing.T) {
	baseSrv, st, db, auth := setupEnrollmentTestServer(t)

	// OCL-ENR-009: Scope reduction permanently prunes unredeemed enrollments & invalidates over-scoped codes.
	idSc, rawSc, hashSc, _ := MintEnrollmentCapability()
	now := time.Now().UTC()
	if err := st.CreateEnrollmentAuthorized(auth, Enrollment{
		ID: idSc, CapHash: hashSc, AllowedScopes: []string{"mcp:tools", "offline_access"}, CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("create enrollment: %v", err)
	}
	// Reduce publication policy to mcp:tools only.
	if _, err := st.SetPublicationPolicyAuthorized(auth, PublicationAuthorityPolicy{
		TenantID: auth.TenantID, RouteID: auth.RouteID, Purpose: PurposeMCP, AllowedScopes: []string{"mcp:tools"},
	}); err != nil {
		t.Fatalf("reduce publication policy: %v", err)
	}
	enrAfter, err := st.GetEnrollmentByID(idSc, auth.TenantID, auth.RouteID)
	if err != nil || strings.Join(enrAfter.AllowedScopes, " ") != "mcp:tools" {
		t.Fatalf("expected enrollment scopes pruned to mcp:tools, got %#v err=%v", enrAfter, err)
	}

	// OCL-ENR-005: Revoking issuing publisher key blocks provisional DCR on existing open enrollment!
	if _, err := db.SQL().Exec(`UPDATE agent_keys SET status='revoked', revoked_at=? WHERE id=?`, now.Format(time.RFC3339Nano), auth.OwnerKeyID); err != nil {
		t.Fatalf("revoke owner key: %v", err)
	}
	srvSc := newConnScopedServer(baseSrv, rawSc)
	rec := httptest.NewRecorder()
	srvSc.ServeEnrollmentRegister(rec, httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(`{"client_name":"Late","redirect_uris":["https://chatgpt.com/connector_platform_oauth_redirect"]}`)), rawSc)
	if rec.Code != http.StatusGone {
		t.Fatalf("DCR after issuing key revocation should fail closed with 410, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestCapabilityEnrollmentMemStoreParity(t *testing.T) {
	m := NewMemStore()
	auth := PublicationMutationAuthority{TenantID: "t1", RouteID: "r1", OwnerKeyID: "key-1"}
	m.SetAgentKeyStatus(auth.OwnerKeyID, auth.TenantID, true, nil)
	m.SetPublicationAuthority(auth.TenantID, auth.RouteID, auth.OwnerKeyID, true, false)
	id, _, hash, _ := MintEnrollmentCapability()
	now := time.Now().UTC()
	e := Enrollment{ID: id, CapHash: hash, AllowedScopes: []string{"mcp:tools"}, CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	if err := m.CreateEnrollmentAuthorized(auth, e); err != nil {
		t.Fatalf("MemStore create: %v", err)
	}
	// Duplicate ID and duplicate CapHash must fail just like SQLite (OCL-ENR-007).
	if err := m.CreateEnrollmentAuthorized(auth, e); err == nil {
		t.Fatalf("MemStore should reject duplicate enrollment ID")
	}
	e2 := e
	e2.ID = "enr_other_id"
	if err := m.CreateEnrollmentAuthorized(auth, e2); err == nil {
		t.Fatalf("MemStore should reject duplicate cap_hash")
	}
	// Duplicate client ID rejected.
	c := Client{ID: "cli_dup", Name: "A", RedirectURIs: []string{"https://chatgpt.com/connector_platform_oauth_redirect"}, Tenant: "t1", Route: "r1", CreatedAt: now}
	if _, err := m.RegisterEnrollmentCandidate(hash, "t1", "r1", c, now); err != nil {
		t.Fatalf("MemStore candidate 1: %v", err)
	}
	if _, err := m.RegisterEnrollmentCandidate(hash, "t1", "r1", c, now); err == nil {
		t.Fatalf("MemStore should reject duplicate client ID")
	}
}

// OCL-CLOSE-002 acceptance: injecting a failure during the replacement
// insertion must leave the previous enrollment and its bound credentials
// fully valid — reauthorization is one transaction, never destroy-then-create.
func TestReauthorizeEnrollmentAtomicRollbackOnReplacementFailure(t *testing.T) {
	_, st, _, auth := setupEnrollmentTestServer(t)
	now := time.Now().UTC()

	// Previous enrollment already redeemed by a client with a grant.
	prevID, _, prevHash, err := MintEnrollmentCapability()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if err := st.CreateEnrollmentAuthorized(auth, Enrollment{
		ID: prevID, CapHash: prevHash, AllowedScopes: []string{"mcp:tools"},
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create prev: %v", err)
	}
	clientID := "cli_reauth_client"
	if _, err := st.RegisterEnrollmentCandidate(prevHash, auth.TenantID, auth.RouteID, Client{
		ID: clientID, Name: "Reauth", RedirectURIs: []string{"https://chatgpt.com/connector_platform_oauth_redirect"},
		Tenant: auth.TenantID, Route: auth.RouteID, CreatedAt: now,
	}, now); err != nil {
		t.Fatalf("register candidate: %v", err)
	}
	if _, _, err := st.SettleEnrollmentCodeWithOpaqueRefresh(prevHash, "", clientID, auth.TenantID, auth.RouteID, nil, now); err == nil {
		t.Fatalf("settlement without a code should fail here; using direct state check instead")
	}
	// Force the enrollment into redeemed state to model a settled connection.
	if _, err := st.db.Exec(`UPDATE authz_enrollments SET state=?, claimed_client_id=? WHERE id=?`,
		EnrollmentStateRedeemed, clientID, prevID); err != nil {
		t.Fatalf("force redeem: %v", err)
	}
	// The candidate registration already created a PENDING grant; activate it.
	if err := st.ApproveGrant(clientID, auth.TenantID, auth.RouteID); err != nil {
		t.Fatalf("activate grant: %v", err)
	}

	// Replacement collides with an existing enrollment ID -> insert fails and
	// the whole transaction must roll back.
	blockerID, _, blockerHash, _ := MintEnrollmentCapability()
	if err := st.CreateEnrollmentAuthorized(auth, Enrollment{
		ID: blockerID, CapHash: blockerHash, AllowedScopes: []string{"mcp:tools"},
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create blocker: %v", err)
	}
	replID, _, replHash, _ := MintEnrollmentCapability()
	repl := Enrollment{
		ID: blockerID, CapHash: replHash, AllowedScopes: []string{"mcp:tools"},
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	_ = replID
	if _, err := st.ReauthorizeEnrollmentAuthorized(auth, prevID, repl, now); err == nil {
		t.Fatalf("reauthorization with duplicate replacement ID should fail")
	}

	// Previous connection must remain fully valid after the failed attempt.
	var state, claimed string
	if err := st.db.QueryRow(`SELECT state, claimed_client_id FROM authz_enrollments WHERE id=?`, prevID).
		Scan(&state, &claimed); err != nil {
		t.Fatalf("reload prev enrollment: %v", err)
	}
	if state != EnrollmentStateRedeemed || claimed != clientID {
		t.Fatalf("prev enrollment mutated by failed reauthorization: state=%q claimed=%q", state, claimed)
	}
	g, err := st.GetGrant(clientID, auth.TenantID, auth.RouteID)
	if err != nil || g == nil || g.Status != GrantActive {
		t.Fatalf("previous grant must remain ACTIVE after failed reauthorization: %v %+v", err, g)
	}
	c, err := st.GetClient(clientID)
	if err != nil || c == nil || c.RevokedAt != nil {
		t.Fatalf("previous client must remain unrevoked after failed reauthorization: %v", err)
	}

	// The successful path: distinct replacement ID commits atomically.
	repl2 := repl
	repl2.ID, _, repl2.CapHash, _ = MintEnrollmentCapability()
	res, err := st.ReauthorizeEnrollmentAuthorized(auth, prevID, repl2, now)
	if err != nil {
		t.Fatalf("successful reauthorization failed: %v", err)
	}
	if res.PreviousEnrollmentID != prevID || res.ReplacementID != repl2.ID || res.ClientID != clientID || !res.RevokedGrant {
		t.Fatalf("unexpected replacement result: %+v", res)
	}
	if err := st.db.QueryRow(`SELECT state FROM authz_enrollments WHERE id=?`, prevID).Scan(&state); err != nil || state != EnrollmentStateRevoked {
		t.Fatalf("prev enrollment should be revoked after successful reauthorization: %q %v", state, err)
	}
	if g2, _ := st.GetGrant(clientID, auth.TenantID, auth.RouteID); g2 == nil || g2.Status != GrantRevoked {
		t.Fatalf("grant should be revoked after successful reauthorization")
	}
	if _, err := st.GetEnrollmentByID(repl2.ID, auth.TenantID, auth.RouteID); err != nil {
		t.Fatalf("replacement enrollment should exist after commit: %v", err)
	}
}

// OCL-CLOSE-002: MemStore semantic parity for transactional reauthorization.
func TestReauthorizeEnrollmentMemStoreParity(t *testing.T) {
	m := NewMemStore()
	auth := PublicationMutationAuthority{TenantID: "t1", RouteID: "r1", OwnerKeyID: "key-owner12345678"}
	m.SetAgentKeyStatus(auth.OwnerKeyID, auth.TenantID, true, nil)
	m.SetPublicationAuthority(auth.TenantID, auth.RouteID, auth.OwnerKeyID, true, false)
	now := time.Now().UTC()

	prevID, _, prevHash, _ := MintEnrollmentCapability()
	if err := m.CreateEnrollmentAuthorized(auth, Enrollment{
		ID: prevID, CapHash: prevHash, AllowedScopes: []string{"mcp:tools"},
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
	// Failure case: duplicate replacement ID must leave prev open.
	blockerID, _, blockerHash, _ := MintEnrollmentCapability()
	if err := m.CreateEnrollmentAuthorized(auth, Enrollment{
		ID: blockerID, CapHash: blockerHash, AllowedScopes: []string{"mcp:tools"},
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create blocker: %v", err)
	}
	repl := Enrollment{ID: blockerID, CapHash: blockerHash + "x", AllowedScopes: []string{"mcp:tools"},
		CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if _, err := m.ReauthorizeEnrollmentAuthorized(auth, prevID, repl, now); err == nil {
		t.Fatalf("duplicate replacement ID should fail in MemStore")
	}
	if p, _ := m.GetEnrollmentByID(prevID, auth.TenantID, auth.RouteID); p == nil || p.State != EnrollmentStateOpen {
		t.Fatalf("prev enrollment must remain open after failed reauthorization (parity)")
	}
	// Success case.
	repl2 := repl
	repl2.ID = "enr_replacement_ok"
	res, err := m.ReauthorizeEnrollmentAuthorized(auth, prevID, repl2, now)
	if err != nil {
		t.Fatalf("MemStore reauthorize: %v", err)
	}
	if res == nil || res.ReplacementID != repl2.ID {
		t.Fatalf("unexpected MemStore result: %+v", res)
	}
	if p, _ := m.GetEnrollmentByID(prevID, auth.TenantID, auth.RouteID); p == nil || p.State != EnrollmentStateRevoked {
		t.Fatalf("prev enrollment should be revoked (parity)")
	}
	if r, _ := m.GetEnrollmentByID(repl2.ID, auth.TenantID, auth.RouteID); r == nil {
		t.Fatalf("replacement should exist (parity)")
	}
}

// OCL-CLOSE-003: lifecycle projection separates durable authorization state
// from observed activity. HTTP 200 without a proven tools/call never reports
// Operational, and historical success never outweighs a later rejection.
func TestConnectionLifecycleProjectionSeparatesDimensions(t *testing.T) {
	now := time.Now().UTC()
	client := "cli_lifecycle"

	enr := Enrollment{ID: "enr_lc", State: EnrollmentStateRedeemed, ClaimedClientID: client,
		CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	obs := func(o HostObservation) []HostObservation { return []HostObservation{o} }

	// HTTP 200 success on initialize only -> Initialized, never Operational.
	got := ProjectActivityState(enr, obs(HostObservation{ClientID: client, Stage: StageClientMCPObserved,
		MCPOpKind: MCPOpKindInitialize, TransportStatus: "ok", ResultCategory: "ok", ObservedAt: now}), now)
	if got != ActivityStateInitialized {
		t.Fatalf("initialize should be Initialized, got %q", got)
	}
	// Legacy row with no op kind (HTTP 200 only) proves nothing.
	got = ProjectActivityState(enr, obs(HostObservation{ClientID: client, Stage: StageClientMCPObserved,
		TransportStatus: "ok", ResultCategory: "ok", ObservedAt: now}), now)
	if got != ActivityStateUnobserved {
		t.Fatalf("legacy unclassified row should be Unobserved, got %q", got)
	}
	// Proven tools/call -> Operational.
	got = ProjectActivityState(enr, obs(HostObservation{ClientID: client, Stage: StageClientMCPObserved,
		MCPOpKind: MCPOpKindToolsCall, TransportStatus: "ok", ResultCategory: "ok", ObservedAt: now}), now)
	if got != ActivityStateOperational {
		t.Fatalf("tools/call should be Operational, got %q", got)
	}
	// Later authentication rejection outweighs historical success.
	got = ProjectActivityState(enr, []HostObservation{
		{ClientID: client, Stage: StageClientMCPObserved, MCPOpKind: MCPOpKindToolsCall,
			TransportStatus: "ok", ResultCategory: "ok", ObservedAt: now.Add(-time.Hour)},
		{ClientID: client, Stage: StageClientMCPObserved, TransportStatus: "ok",
			ResultCategory: "denied", ObservedAt: now},
	}, now)
	if got != ActivityStateOffline {
		t.Fatalf("denied after success should be Offline, got %q", got)
	}
	// Stale success (beyond freshness) is not current evidence.
	got = ProjectActivityState(enr, obs(HostObservation{ClientID: client, Stage: StageClientMCPObserved,
		MCPOpKind: MCPOpKindToolsCall, TransportStatus: "ok", ResultCategory: "ok",
		ObservedAt: now.Add(-3 * 24 * time.Hour)}), now)
	if got != ActivityStateUnobserved {
		t.Fatalf("stale success should be Unobserved, got %q", got)
	}
	// Durable authorization state is independent of activity.
	if got := ProjectAuthorizationState(enr, now, nil, nil, nil); got != AuthzStateUnverified {
		t.Fatalf("redeemed without evidence should be Unverified, got %q", got)
	}
	revoked := enr
	rv := now
	revoked.RevokedAt = &rv
	if got := ProjectAuthorizationState(revoked, now, nil, nil, nil); got != AuthzStateRevoked {
		t.Fatalf("revoked should stay Revoked regardless of observations, got %q", got)
	}
	// Unredeemed + past expiry -> Expired (authorization), not activity-derived.
	unredeemed := Enrollment{ID: "enr_x", State: EnrollmentStateOpen, ExpiresAt: now.Add(-time.Minute)}
	if got := ProjectAuthorizationState(unredeemed, now, nil, nil, nil); got != AuthzStateExpired {
		t.Fatalf("expired unredeemed should be Expired, got %q", got)
	}
}
