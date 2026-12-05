package relay

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/store"
)

func TestAuditSEC003_ChallengeBindingAndPerKeyIsolation(t *testing.T) {
	nc := newNonceCache()
	nc.maxPerKey = 2
	exp := time.Now().Add(time.Minute)

	if !nc.reserve("n1", "key-a", "tenant-a", exp) {
		t.Fatal("expected reserve n1 for key-a to succeed")
	}
	if !nc.reserve("n2", "key-a", "tenant-a", exp) {
		t.Fatal("expected reserve n2 for key-a to succeed")
	}
	// Per-key cap stops key-a from starving key-b.
	if nc.reserve("n3", "key-a", "tenant-a", exp) {
		t.Fatal("expected key-a 3rd challenge to be capped by maxPerKey")
	}
	if !nc.reserve("nb1", "key-b", "tenant-b", exp) {
		t.Fatal("expected key-b to remain unaffected by key-a saturation")
	}

	// Wrong key cannot peek or consume key-a's challenge.
	if _, ok := nc.peek("n1", "key-b", "tenant-b"); ok {
		t.Fatal("cross-agent peek succeeded")
	}
	if _, ok := nc.consume("n1", "key-b", "tenant-b"); ok {
		t.Fatal("cross-agent consume succeeded")
	}
	// key-a's challenge must still be intact after failed cross-agent attempt.
	if _, ok := nc.peek("n1", "key-a", "tenant-a"); !ok {
		t.Fatal("key-a challenge was destroyed by cross-agent attempt")
	}
	// Valid atomic consume succeeds exactly once.
	if _, ok := nc.consume("n1", "key-a", "tenant-a"); !ok {
		t.Fatal("valid consume failed")
	}
	if _, ok := nc.consume("n1", "key-a", "tenant-a"); ok {
		t.Fatal("replayed consume succeeded")
	}
}

func TestAuditSEC004_TenantAdmissionAffirmativeOnly(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "ocliv.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s, err := New(Options{DB: db, Namespace: "t.example.test", RelayHost: "relay.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, tc := range []struct {
		id     string
		status string
		want   bool
	}{
		{"t-active", "active", true},
		{"t-susp", "suspended", false},
		{"t-pending", "pending", false},
		{"t-weird", "unknown-state", false},
		{"t-empty", "", false},
	} {
		if _, err := db.SQL().Exec(`INSERT INTO tenants(id, status, created_at) VALUES(?,?,?)`, tc.id, tc.status, now); err != nil {
			t.Fatal(err)
		}
		if got := s.identityAdmitted(tc.id, "active"); got != tc.want {
			t.Errorf("identityAdmitted(%q, active) = %v, want %v", tc.status, got, tc.want)
		}
	}
}

func TestAuditSEC005_StreamRegistryRevocationAndIsolation(t *testing.T) {
	reg := newStreamRegistry()
	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelA()
	defer cancelB()
	closedA, closedB := false, false

	reg.register("req-a", activeManagedStream{
		tenantID: "t1", routeID: "r1", clientID: "cli-a", tokenID: "tok-a",
		cancel: cancelA, closeConn: func() { closedA = true },
	})
	reg.register("req-b", activeManagedStream{
		tenantID: "t1", routeID: "r1", clientID: "cli-b", tokenID: "tok-b",
		cancel: cancelB, closeConn: func() { closedB = true },
	})

	if n := reg.cancelClient("t1", "r1", "cli-a"); n != 1 {
		t.Fatalf("cancelClient returned %d, want 1", n)
	}
	if ctxA.Err() == nil || !closedA {
		t.Fatal("revoked client stream was not cancelled and closed")
	}
	if ctxB.Err() != nil || closedB {
		t.Fatal("unrelated client stream was wrongly cancelled")
	}
}

func TestAuditSEC007_ScopeMappingLeastPrivilege(t *testing.T) {
	if got := mapManagedOAuthScopesToIngress([]string{"mcp:tools"}); len(got) != 1 || got[0] != "ocliv:read" {
		t.Fatalf("mcp:tools must map strictly to [ocliv:read], got %v", got)
	}
	if got := mapManagedOAuthScopesToIngress(nil); len(got) != 1 || got[0] != "ocliv:read" {
		t.Fatalf("empty scopes must default to [ocliv:read], got %v", got)
	}
	if got := mapManagedOAuthScopesToIngress([]string{"mcp:tools", "ocliv:write"}); len(got) != 2 || got[0] != "ocliv:read" || got[1] != "ocliv:write" {
		t.Fatalf("ocliv:write must map to [ocliv:read ocliv:write], got %v", got)
	}
}

func TestAuditSEC010_TrustedLocalEdgePeer(t *testing.T) {
	if !isTrustedLocalEdgePeer("@") {
		t.Fatal("expected Unix domain socket peer '@' to be trusted")
	}
	if !isTrustedLocalEdgePeer("127.0.0.1:12345") {
		t.Fatal("expected loopback TCP peer to be trusted")
	}
	if isTrustedLocalEdgePeer("203.0.113.10:443") {
		t.Fatal("remote IP must not be treated as trusted local edge peer")
	}
}

func TestAuditSEC014_RedeemRejectsQueryCredentials(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "ocliv.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s, err := New(Options{DB: db, Namespace: "t.example.test", RelayHost: "relay.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://app.t.example.test/_ocliv/redeem?code=leaked", strings.NewReader("code=leaked"))
	req.Host = "app.t.example.test"
	req.Header.Set("Origin", "http://app.t.example.test")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	s.handleRedeem(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("redeem with query code returned %d, want 400", rec.Code)
	}
}

func TestAuditRR010_RedeemRejectsExpiredLeaseAtomically(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "ocliv.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s, err := New(Options{DB: db, Namespace: "t.example.test", RelayHost: "relay.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	past := now.Add(-time.Minute).Format(time.RFC3339Nano)
	_, err = db.SQL().Exec(`INSERT INTO tenants(id, status, created_at) VALUES('t1','active',?)`, now.Format(time.RFC3339Nano))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.SQL().Exec(`INSERT INTO leases(id, tenant_id, agent_key_id, hostname, label, port, access_mode, generation, token_generation, status, expires_at, created_at)
		VALUES('l-exp','t1','k1','exp.t.example.test','exp',8080,'protected',1,1,'ACTIVE',?,?)`, past, now.Format(time.RFC3339Nano))
	if err != nil {
		t.Fatal(err)
	}
	rawTok, tokRow, err := prepareAccessToken("visitor", 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := insertAccessTokenRow(db.SQL(), "l-exp", "visitor", 1, tokRow); err != nil {
		t.Fatal(err)
	}
	_, ok, ierr := s.redeemShareTokenAtomic("exp.t.example.test", rawTok, "row-1", "ver-1", now)
	if ierr != nil || ok {
		t.Fatalf("expected expired lease redemption to be denied (ok=%v err=%v)", ok, ierr)
	}
	var uses int
	if err := db.SQL().QueryRow(`SELECT uses FROM access_tokens WHERE id=?`, tokRow.id).Scan(&uses); err != nil {
		t.Fatal(err)
	}
	if uses != 0 {
		t.Fatalf("share token uses = %d, want 0 (must not consume token on expired lease)", uses)
	}
}
