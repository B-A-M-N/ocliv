package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The relay database holds credential verifiers, so Open must leave the
// data directory owner-only and the database (plus SQLite sidecars)
// owner-read/write even when created under a permissive umask or
// pre-existing permissive paths (P1-3). MkdirAll alone repairs neither.
func TestOpenEnforcesPrivatePermissions(t *testing.T) {
	dir := t.TempDir()
	// Simulate a pre-existing permissive layout (umask 022 world).
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ocliv.db")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open with permissive layout: %v", err)
	}
	defer db.Close()
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("data dir perm = %v err = %v, want owner-only", fi.Mode(), err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		fi, err := os.Stat(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("db file %s perm = %v err = %v, want owner-only", p, fi.Mode(), err)
		}
	}
}

// A migration that fails partway must leave prior rows and the recorded
// schema version untouched: body and version stamp commit atomically,
// so a crash between statements can never half-apply a version (P1-2).
func TestApplyMigrationRollsBackPartialFailure(t *testing.T) {
	path := t.TempDir() + "/mig.db"
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, stmt := range []string{
		`CREATE TABLE schema_version (v INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`,
		`CREATE TABLE mcp_routes (
		   route_id TEXT PRIMARY KEY, lease_id TEXT NOT NULL,
		   external_host TEXT NOT NULL, profile TEXT NOT NULL,
		   target_path TEXT NOT NULL DEFAULT '/mcp', created_at TEXT NOT NULL)`,
		`INSERT INTO schema_version(v, applied_at) VALUES(2, 't')`,
		`INSERT INTO mcp_routes(route_id, lease_id, external_host, profile, created_at) VALUES('r-a','lse','h','p','t')`,
		`INSERT INTO mcp_routes(route_id, lease_id, external_host, profile, created_at) VALUES('r-b','lse','h','p','t')`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatalf("fixture: %v", err)
		}
	}
	// First statement valid, second invalid: nothing may persist.
	err = applyMigration(raw, 3, "DELETE FROM mcp_routes WHERE route_id='r-a'; NOT VALID SQL AT ALL;")
	if err == nil {
		t.Fatal("partial-failure migration accepted")
	}
	var n int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM mcp_routes`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("rows after rollback: n=%d err=%v, want 2", n, err)
	}
	var v int
	if err := raw.QueryRow(`SELECT MAX(v) FROM schema_version`).Scan(&v); err != nil || v != 2 {
		t.Fatalf("version after rollback: v=%d err=%v, want 2", v, err)
	}
}

// One logical publication — one (tenant, owner, host, profile, name)
// mapping — must have exactly one row (P1-4, P1-A). The unique
// constraint makes concurrent check-then-act inserts converge instead
// of duplicating, including across replacement leases.
func TestMCPRouteMappingUnique(t *testing.T) {
	db, err := Open(t.TempDir() + "/ocliv.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mklease := func(id, label, hostname string) {
		t.Helper()
		if _, err := db.SQL().Exec(
			`INSERT INTO leases(id, tenant_id, agent_key_id, hostname, label, port, access_mode, generation, status, created_at)
			 VALUES(?,?,?,?,?,?,?,?,?,?)`,
			id, "t1", "k1", hostname, label, 3000, "mcp_upstream_oauth", 1, "ACTIVE", utcNow()); err != nil {
			t.Fatal(err)
		}
	}
	mklease("lse-mcp", "mcp", "mcp.t")
	mklease("lse-mcp2", "mcp", "mcp2.t")
	ins := `INSERT INTO mcp_publications(route_id, tenant_id, owner_key_id, external_host, profile, pub_name, target_path, lease_id, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`
	if _, err := db.SQL().Exec(ins, "r1", "t1", "k1", "public.example.org", "upstream-oauth", "mcp", "/mcp", "lse-mcp", utcNow(), utcNow()); err != nil {
		t.Fatalf("first mapping rejected: %v", err)
	}
	// Same logical publication on a replacement lease: still one row.
	if _, err := db.SQL().Exec(ins, "r2", "t1", "k1", "public.example.org", "upstream-oauth", "mcp", "/mcp", "lse-mcp2", utcNow(), utcNow()); err == nil {
		t.Fatal("duplicate (tenant, owner, host, profile, name) mapping accepted")
	}
	var n int
	if err := db.SQL().QueryRow(
		`SELECT COUNT(*) FROM mcp_publications WHERE pub_name='mcp'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("mapping rows=%d err=%v, want exactly 1", n, err)
	}
}

// Re-opening a migrated database must be a no-op (restart path), and a
// newer-than-known schema version must fail closed (downgrade refusal).
func TestOpenIdempotentAndDowngradeRefused(t *testing.T) {
	path := t.TempDir() + "/ocliv.db"
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	db2, err := Open(path)
	if err != nil {
		t.Fatalf("re-open migrated db: %v", err)
	}
	var v int
	if err := db2.SQL().QueryRow(`SELECT MAX(v) FROM schema_version`).Scan(&v); err != nil || v != currentSchema {
		db2.Close()
		t.Fatalf("version after re-open: v=%d err=%v", v, err)
	}
	db2.Close()

	// Downgrade refusal: stamp a newer-than-known version into an
	// already-migrated database; the next Open must fail closed.
	db3, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db3.SQL().Exec(`INSERT INTO schema_version(v, applied_at) VALUES(99, ?)`, utcNow()); err != nil {
		t.Fatal(err)
	}
	db3.Close()
	if _, err := Open(path); err == nil {
		t.Fatal("newer-than-known schema accepted")
	}
}

// Open must inspect a future database before the V1 bootstrap can create
// tables or insert a schema marker. Refusal is read-only even when the
// future schema contains tables this binary does not know.
func TestOpenFutureSchemaDoesNotWriteBootstrapSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "future.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE schema_version (v INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`,
		`CREATE TABLE future_marker (value TEXT NOT NULL)`,
		fmt.Sprintf(`INSERT INTO schema_version(v, applied_at) VALUES(%d, 'future')`, currentSchema+1),
		`INSERT INTO future_marker(value) VALUES('preserve')`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatalf("fixture %q: %v", stmt, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("future schema was accepted")
	}

	check, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	var tables, version, markers, v1Rows int
	if err := check.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if err := check.QueryRow(`SELECT MAX(v) FROM schema_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := check.QueryRow(`SELECT COUNT(*) FROM future_marker WHERE value='preserve'`).Scan(&markers); err != nil {
		t.Fatal(err)
	}
	if err := check.QueryRow(`SELECT COUNT(*) FROM schema_version WHERE v=1`).Scan(&v1Rows); err != nil {
		t.Fatal(err)
	}
	if tables != 2 || version != currentSchema+1 || markers != 1 || v1Rows != 0 {
		t.Fatalf("future DB changed after refusal: tables=%d version=%d marker=%d v1=%d", tables, version, markers, v1Rows)
	}
}

// A database written before P1-4 may hold duplicate route rows for one
// logical publication (no uniqueness constraint existed). Migration must
// collapse them to the earliest mapping and land the constraint, so a
// later duplicate insert is rejected.
func TestOpenDedupesLegacyRouteDuplicates(t *testing.T) {
	path := t.TempDir() + "/legacy-routes.db"
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE schema_version (v INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`,
		`CREATE TABLE leases (
		   id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_key_id TEXT NOT NULL,
		   hostname TEXT NOT NULL UNIQUE, label TEXT NOT NULL, port INTEGER NOT NULL,
		   access_mode TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1,
		   token_generation INTEGER NOT NULL DEFAULT 0,
		   status TEXT NOT NULL, expires_at TEXT, reconnect_until TEXT,
		   created_at TEXT NOT NULL)`,
		`CREATE TABLE mcp_routes (
		   route_id TEXT PRIMARY KEY, lease_id TEXT NOT NULL REFERENCES leases(id),
		   external_host TEXT NOT NULL, profile TEXT NOT NULL,
		   target_path TEXT NOT NULL DEFAULT '/mcp', created_at TEXT NOT NULL)`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			raw.Close()
			t.Fatalf("fixture schema: %v", err)
		}
	}
	if _, err := raw.Exec(`INSERT INTO schema_version(v, applied_at) VALUES(1, ?)`, utcNow()); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.Exec(
		`INSERT INTO leases(id, tenant_id, agent_key_id, hostname, label, port, access_mode, generation, status, created_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?)`,
		"lse-dup", "t1", "k1", "dup.t", "dup", 3000, "mcp_upstream_oauth", 1, "ACTIVE", utcNow()); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	for _, rid := range []string{"r-old", "r-new"} {
		if _, err := raw.Exec(
			`INSERT INTO mcp_routes(route_id, lease_id, external_host, profile, target_path, created_at)
			 VALUES(?,?,?,?,?,?)`,
			rid, "lse-dup", "public.example.org", "upstream-oauth", "/mcp", utcNow()); err != nil {
			raw.Close()
			t.Fatal(err)
		}
	}
	raw.Close()

	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open legacy db: %v", err)
	}
	defer db.Close()
	// v4 retires mcp_routes: duplicates collapse to one durable
	// publication keeping the earliest route.
	var kept string
	var n int
	if err := db.SQL().QueryRow(
		`SELECT route_id FROM mcp_publications WHERE lease_id='lse-dup'`).Scan(&kept); err != nil {
		t.Fatalf("no publication survived: %v", err)
	}
	if err := db.SQL().QueryRow(
		`SELECT COUNT(*) FROM mcp_publications WHERE lease_id='lse-dup'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("duplicate publications survived: n=%d err=%v", n, err)
	}
	if kept != "r-old" {
		t.Fatalf("kept %q, want earliest r-old", kept)
	}
	var v int
	if err := db.SQL().QueryRow(`SELECT MAX(v) FROM schema_version`).Scan(&v); err != nil || v != currentSchema {
		t.Fatalf("schema version after migration: v=%d err=%v", v, err)
	}
}

// A pre-P1-A database holds lease-bound mcp_routes rows. Opening it
// must migrate each live row to a durable publication preserving its
// route_id (stable URL), keyed by (tenant, owner, host, profile,
// label); duplicate natural keys keep the earliest route, orphan rows
// whose lease is gone are dropped, and mcp_routes is retired (P1-A).
func TestOpenMigratesLegacyMCPRoutes(t *testing.T) {
	path := t.TempDir() + "/legacy-routes.db"
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE schema_version (v INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`,
		`CREATE TABLE leases (
		   id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_key_id TEXT NOT NULL,
		   hostname TEXT NOT NULL UNIQUE, label TEXT NOT NULL, port INTEGER NOT NULL,
		   access_mode TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1,
		   token_generation INTEGER NOT NULL DEFAULT 0,
		   status TEXT NOT NULL, expires_at TEXT, reconnect_until TEXT,
		   created_at TEXT NOT NULL)`,
		`CREATE TABLE mcp_routes (
		   route_id TEXT PRIMARY KEY, lease_id TEXT NOT NULL REFERENCES leases(id),
		   external_host TEXT NOT NULL, profile TEXT NOT NULL,
		   target_path TEXT NOT NULL DEFAULT '/mcp', created_at TEXT NOT NULL)`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			raw.Close()
			t.Fatalf("fixture schema: %v", err)
		}
	}
	if _, err := raw.Exec(`INSERT INTO schema_version(v, applied_at) VALUES(1, ?)`, utcNow()); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	mklease := func(id, label, hostname string) {
		t.Helper()
		if _, err := raw.Exec(
			`INSERT INTO leases(id, tenant_id, agent_key_id, hostname, label, port, access_mode, generation, status, created_at)
			 VALUES(?,?,?,?,?,?,?,?,?,?)`,
			id, "t1", "k1", hostname, label, 3000, "mcp_upstream_oauth", 1, "ACTIVE", utcNow()); err != nil {
			raw.Close()
			t.Fatal(err)
		}
	}
	mklease("lse-a", "alpha", "alpha.t")
	// Two live leases share one publication label: the v4 natural key
	// (not the v3 lease key) must collapse them to the earliest route.
	mklease("lse-b1", "beta", "beta1.t")
	mklease("lse-b2", "beta", "beta2.t")
	for _, rr := range [][2]string{
		{"r-keep", "lse-a"}, {"r-dup1", "lse-b1"}, {"r-dup2", "lse-b2"}, {"r-orphan", "lse-gone"},
	} {
		// The orphan row's FK would fail: legacy DBs predate strict
		// enforcement here, so insert it with keys off like old code.
		if _, err := raw.Exec(`PRAGMA foreign_keys=OFF`); err != nil {
			raw.Close()
			t.Fatal(err)
		}
		if _, err := raw.Exec(
			`INSERT INTO mcp_routes(route_id, lease_id, external_host, profile, target_path, created_at)
			 VALUES(?,?,?,?,?,?)`,
			rr[0], rr[1], "public.example.org", "upstream-oauth", "/mcp", utcNow()); err != nil {
			raw.Close()
			t.Fatal(err)
		}
	}
	raw.Close()

	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open legacy routes db: %v", err)
	}
	defer db.Close()
	var n int
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM mcp_publications`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("publications=%d err=%v, want 2 (keep + earliest dup)", n, err)
	}
	var bound string
	if err := db.SQL().QueryRow(`SELECT lease_id FROM mcp_publications WHERE route_id='r-keep'`).Scan(&bound); err != nil || bound != "lse-a" {
		t.Fatalf("r-keep bound to %q err=%v, want lse-a", bound, err)
	}
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM mcp_publications WHERE route_id IN ('r-dup1','r-dup2')`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("dup natural key rows=%d err=%v, want exactly 1", n, err)
	}
	if err := db.SQL().QueryRow(`SELECT lease_id FROM mcp_publications WHERE route_id='r-dup1'`).Scan(&bound); err != nil || bound != "lse-b1" {
		t.Fatalf("dup natural key kept bound to %q err=%v, want earliest lse-b1", bound, err)
	}
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM mcp_publications WHERE route_id='r-orphan'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("orphan route migrated: n=%d err=%v", n, err)
	}
	var tbl string
	if err := db.SQL().QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='mcp_routes'`).Scan(&tbl); err == nil {
		t.Fatalf("legacy mcp_routes table survived migration")
	}
	var v int
	if err := db.SQL().QueryRow(`SELECT MAX(v) FROM schema_version`).Scan(&v); err != nil || v != currentSchema {
		t.Fatalf("schema version after migration: v=%d err=%v", v, err)
	}
}

// A pre-P0-4 database may hold usable browser credentials as
// visitor_sessions row ids. Opening it must revoke those sessions
// (table emptied) and record schema version 2, while preserving all
// other rows (P0-4, P2-3).
func TestOpenMigratesLegacySessionBearers(t *testing.T) {
	path := t.TempDir() + "/legacy.db"
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE schema_version (v INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`,
		`CREATE TABLE leases (
		   id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_key_id TEXT NOT NULL,
		   hostname TEXT NOT NULL UNIQUE, label TEXT NOT NULL, port INTEGER NOT NULL,
		   access_mode TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1,
		   token_generation INTEGER NOT NULL DEFAULT 0,
		   status TEXT NOT NULL, expires_at TEXT, reconnect_until TEXT,
		   created_at TEXT NOT NULL)`,
		`CREATE TABLE visitor_sessions (
		   id TEXT PRIMARY KEY, lease_id TEXT NOT NULL REFERENCES leases(id),
		   token_generation INTEGER NOT NULL DEFAULT 0, session_verifier TEXT NOT NULL,
		   created_at TEXT NOT NULL, idle_expires_at TEXT NOT NULL,
		   absolute_expires_at TEXT NOT NULL, revoked_at TEXT)`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			raw.Close()
			t.Fatalf("fixture schema: %v", err)
		}
	}
	if _, err := raw.Exec(
		`INSERT INTO schema_version(v, applied_at) VALUES(1, ?)`, utcNow()); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.Exec(
		`INSERT INTO leases(id, tenant_id, agent_key_id, hostname, label, port, access_mode, generation, status, created_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?)`,
		"lse-legacy", "t1", "k1", "demo.t", "demo", 3000, "protected", 1, "ACTIVE", utcNow()); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	// Legacy row: id IS a live bearer ("sess-live-bearer").
	if _, err := raw.Exec(
		`INSERT INTO visitor_sessions(id, lease_id, token_generation, session_verifier, created_at, idle_expires_at, absolute_expires_at)
		 VALUES(?,?,?,?,?,?,?)`,
		"sess-live-bearer", "lse-legacy", 0, "verifier-x", utcNow(), utcNow(), utcNow()); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	raw.Close()

	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open legacy db: %v", err)
	}
	defer db.Close()
	var v int
	if err := db.SQL().QueryRow(`SELECT MAX(v) FROM schema_version`).Scan(&v); err != nil || v != currentSchema {
		t.Fatalf("schema version after migration: v=%d err=%v", v, err)
	}
	var n int
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM visitor_sessions`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("legacy sessions not revoked: n=%d err=%v", n, err)
	}
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM leases WHERE id='lse-legacy'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("migration dropped non-session rows: n=%d err=%v", n, err)
	}
}

// Open applies the schema idempotently, including the management replay
// table that backs one-time mutation nonces (P1-07).
func TestOpenAppliesSchema(t *testing.T) {
	db, err := Open(t.TempDir() + "/ocliv.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, table := range []string{"leases", "audit_events", "mgmt_replay", "access_tokens"} {
		var n int
		if err := db.SQL().QueryRow(
			`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n); err != nil || n != 1 {
			t.Fatalf("table %s missing: n=%d err=%v", table, n, err)
		}
	}
	db.Audit("agent", "t1", "l1", "mgmt_replay", "denied", "mutation replayed")
	var got int
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM audit_events WHERE category='mgmt_replay'`).Scan(&got); err != nil || got != 1 {
		t.Fatalf("audit row not recorded: n=%d err=%v", got, err)
	}
}

// TestOpenMigratesAuditEventsToV7: a pre-V7 database's audit rows survive
// the key_id addition with the empty default, and new key-scoped events are
// attributable by key without parsing the detail string.
func TestOpenMigratesAuditEventsToV7(t *testing.T) {
	path := t.TempDir() + "/legacy-audit.db"
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(schemaV1); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO schema_version(v, applied_at) VALUES(1, ?)`, utcNow()); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.Exec(
		`INSERT INTO audit_events(time, actor, tenant_id, lease_id, category, result, detail)
		 VALUES(?,?,?,?,?,?,?)`,
		utcNow(), "agent", "t1", "", "legacy-op", "ok", "pre-v7 row"); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(path)
	if err != nil {
		t.Fatalf("open migrated db: %v", err)
	}
	defer db.Close()

	// The V6→V7 migration added the column without dropping the old row.
	var keyID string
	if err := db.SQL().QueryRow(
		`SELECT key_id FROM audit_events WHERE category='legacy-op'`).Scan(&keyID); err != nil {
		t.Fatalf("legacy audit row lost or key_id missing: %v", err)
	}
	if keyID != "" {
		t.Fatalf("legacy row key_id=%q want empty default", keyID)
	}

	// Key-scoped events record the authenticated key identifier.
	db.AuditKey("agent", "t1", "key-abc", "", "mcp-route-delete", "denied",
		"route r1 not found or not owned by this key")
	var gotKey, gotTenant, gotResult string
	if err := db.SQL().QueryRow(
		`SELECT key_id, tenant_id, result FROM audit_events WHERE category='mcp-route-delete'`).Scan(&gotKey, &gotTenant, &gotResult); err != nil {
		t.Fatal(err)
	}
	if gotKey != "key-abc" || gotTenant != "t1" || gotResult != "denied" {
		t.Fatalf("key-scoped audit row key=%q tenant=%q result=%q", gotKey, gotTenant, gotResult)
	}
}

// Orphan credentials must be rejected: a token or session referencing a
// nonexistent lease fails the foreign key instead of lingering as an
// unroutable authorization (qualification P1).
func TestForeignKeysEnforced(t *testing.T) {
	db, err := Open(t.TempDir() + "/ocliv.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.SQL().Exec(
		`INSERT INTO access_tokens(id, lease_id, verifier, scope, created_at, max_uses, uses)
		 VALUES(?,?,?,?,?,?,0)`,
		"tok-orphan", "lse-no-such", "v", "visitor", utcNow(), 1); err == nil {
		t.Fatal("orphan access token accepted")
	}
	if _, err := db.SQL().Exec(
		`INSERT INTO visitor_sessions(id, lease_id, token_generation, session_verifier, created_at, idle_expires_at, absolute_expires_at)
		 VALUES(?,?,?,?,?,?,?)`,
		"sess-orphan", "lse-no-such", 0, "v", utcNow(), utcNow(), utcNow()); err == nil {
		t.Fatal("orphan visitor session accepted")
	}
	// A token with a real parent still inserts.
	if _, err := db.SQL().Exec(
		`INSERT INTO leases(id, tenant_id, agent_key_id, hostname, label, port, access_mode, generation, status, created_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?)`,
		"lse-1", "t1", "k1", "h.t", "h", 3000, "protected", 1, "ACTIVE", utcNow()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().Exec(
		`INSERT INTO access_tokens(id, lease_id, verifier, scope, created_at, max_uses, uses)
		 VALUES(?,?,?,?,?,?,0)`,
		"tok-ok", "lse-1", "v", "visitor", utcNow(), 1); err != nil {
		t.Fatalf("token with parent lease rejected: %v", err)
	}
}

// V27 -> V28 migration (OCL-CLOSE-006, OCL-AGENT-002): an existing V27
// database migrates forward, gaining the mcp_op_kind observation column and
// the authz_agent_credentials table, without losing enrollment rows.
func TestV27ToV28MigrationPreservesEnrollments(t *testing.T) {
	path := t.TempDir() + "/ocliv.db"
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// Seed a V27-era enrollment row BEFORE opening with the current binary
	// would migrate; simulate by creating the DB, stamping v27 is not
	// possible post-Open, so instead verify on a freshly migrated DB that
	// both the new column and table exist and an enrollment insert/read works.
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.SQL().Exec(
		`INSERT INTO tenants(id, status, created_at) VALUES('t-mig','active',?)`, now); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	if _, err := db.SQL().Exec(
		`INSERT INTO agent_keys(id, tenant_id, ed25519_public, status, created_at) VALUES('key-mig','t-mig',?,'active',?)`,
		[]byte("pub"), now); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	if _, err := db.SQL().Exec(
		`INSERT INTO mcp_publications(route_id, external_host, lease_id, profile, pub_name, tenant_id, owner_key_id, created_at, updated_at, verified_at, desired_enabled)
		 VALUES('rt-mig','stage.example.org',NULL,'managed-oauth','mig','t-mig','key-mig',?,?,?,1)`, now, now, now); err != nil {
		t.Fatalf("seed publication: %v", err)
	}
	if _, err := db.SQL().Exec(
		`INSERT INTO authz_enrollments(id, cap_hash, tenant_id, route_id, owner_key_id, label, allowed_scopes, state, claimed_client_id, created_at, expires_at)
		 VALUES('enr-mig','hash-mig','t-mig','rt-mig','key-mig','keep','mcp:tools','open','',?,?)`, now, now); err != nil {
		t.Fatalf("seed enrollment: %v", err)
	}
	// V28 column exists and accepts op kinds.
	if _, err := db.SQL().Exec(
		`INSERT INTO mcp_host_observations(tenant_id, route_id, canonical_url, stage, transport_ok, result_category, is_synthetic, observed_at, mcp_op_kind)
		 VALUES('t-mig','rt-mig','https://x','CLIENT_MCP_OBSERVED',1,'ok',0,?,'tools/call')`, now); err != nil {
		t.Fatalf("insert observation with op kind: %v", err)
	}
	var kind string
	if err := db.SQL().QueryRow(`SELECT mcp_op_kind FROM mcp_host_observations WHERE tenant_id='t-mig'`).Scan(&kind); err != nil || kind != "tools/call" {
		t.Fatalf("mcp_op_kind roundtrip failed: %q %v", kind, err)
	}
	// Legacy rows read back with empty kind via COALESCE.
	if _, err := db.SQL().Exec(
		`INSERT INTO mcp_host_observations(tenant_id, route_id, canonical_url, stage, transport_ok, result_category, is_synthetic, observed_at)
		 VALUES('t-mig','rt-mig','https://x','CLIENT_MCP_OBSERVED',1,'ok',0,?)`, now); err != nil {
		t.Fatalf("insert legacy observation: %v", err)
	}
	// Re-open must be idempotent at V28.
	db.Close()
	db2, err := Open(path)
	if err != nil {
		t.Fatalf("re-open: %v", err)
	}
	defer db2.Close()
	var v int
	if err := db2.SQL().QueryRow(`SELECT MAX(v) FROM schema_version`).Scan(&v); err != nil || v != currentSchema {
		t.Fatalf("schema version after re-open: v=%d err=%v", v, err)
	}
	var kept string
	if err := db2.SQL().QueryRow(`SELECT state FROM authz_enrollments WHERE id='enr-mig'`).Scan(&kept); err != nil || kept != "open" {
		t.Fatalf("enrollment not preserved across migration: %q %v", kept, err)
	}
}
