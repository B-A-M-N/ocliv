package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

// TestV24ToV25Migration qualifies the V24 -> V25 security-state migration
// (OCL-R14-005): existing approved ordinary MCP clients, direct operator-approved
// clients, pending authorization transactions, existing refresh credentials,
// revoked clients/grants, conservative default scope migration, absence of
// implicit management write grants, DB reopen idempotency, and interrupted
// migration rollback.
func TestV24ToV25Migration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v24-upgrade.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	raw.SetMaxOpenConns(1)
	if _, err := raw.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.Exec(schemaV1); err != nil {
		raw.Close()
		t.Fatalf("schemaV1: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO schema_version(v, applied_at) VALUES(1, ?)`, utcNow()); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	v2to24 := []struct {
		v   int
		sql string
	}{
		{2, schemaV2}, {3, schemaV3}, {4, schemaV4}, {5, schemaV5},
		{6, schemaV6}, {7, schemaV7}, {8, schemaV8}, {9, schemaV9},
		{10, schemaV10}, {11, schemaV11}, {12, schemaV12}, {13, schemaV13},
		{14, schemaV14}, {15, schemaV15}, {16, schemaV16}, {17, schemaV17},
		{18, schemaV18}, {19, schemaV19}, {20, schemaV20}, {21, schemaV21},
		{22, schemaV22}, {23, schemaV23}, {24, schemaV24},
	}
	for _, m := range v2to24 {
		if err := applyMigration(raw, m.v, m.sql); err != nil {
			raw.Close()
			t.Fatalf("applyMigration v%d: %v", m.v, err)
		}
	}

	now := utcNow()
	// Seed V24 state:
	// 1. Approved ordinary MCP client
	// 2. Direct operator-approved client (skip_pairing=1)
	// 3. Revoked client + revoked grant
	// 4. Pending authorization consent transaction
	// 5. Existing opaque refresh credential
	seedStmts := []string{
		`INSERT INTO authz_clients(id, name, redirect_uris, created_at, tenant_id, route_id, client_mode)
		 VALUES('cli-ordinary', 'Ordinary MCP', '["https://app.example.test/cb"]', '` + now + `', 't1', 'route-mcp', 'public')`,
		`INSERT INTO authz_grants(client_id, tenant_id, route_id, status, created_at, updated_at, skip_pairing, auth_method)
		 VALUES('cli-ordinary', 't1', 'route-mcp', 'active', '` + now + `', '` + now + `', 0, 'pairing')`,

		`INSERT INTO authz_clients(id, name, redirect_uris, created_at, tenant_id, route_id, client_mode)
		 VALUES('cli-direct', 'Direct Approved', '["https://direct.example.test/cb"]', '` + now + `', 't1', 'route-mcp', 'confidential')`,
		`INSERT INTO authz_grants(client_id, tenant_id, route_id, status, created_at, updated_at, skip_pairing, auth_method)
		 VALUES('cli-direct', 't1', 'route-mcp', 'active', '` + now + `', '` + now + `', 1, 'direct_operator')`,

		`INSERT INTO authz_clients(id, name, redirect_uris, created_at, revoked_at, tenant_id, route_id, client_mode)
		 VALUES('cli-revoked', 'Revoked Client', '["https://rev.example.test/cb"]', '` + now + `', '` + now + `', 't1', 'route-mcp', 'public')`,
		`INSERT INTO authz_grants(client_id, tenant_id, route_id, status, created_at, updated_at, skip_pairing, auth_method)
		 VALUES('cli-revoked', 't1', 'route-mcp', 'revoked', '` + now + `', '` + now + `', 0, 'pairing')`,

		`INSERT INTO authz_consent(challenge, client_id, tenant_id, route_id, redirect_uri, code_challenge, state, resource, scope, decision, expires_at)
		 VALUES('ch-pending-v24', 'cli-ordinary', 't1', 'route-mcp', 'https://app.example.test/cb', 'pkce-ch', 'st-1', 'https://edge.test/r/route-mcp/mcp', 'mcp:tools offline_access', 'pending', '2099-01-01T00:00:00Z')`,

		`INSERT INTO authz_opaque_refresh(token_hash, client_id, tenant_id, route_id, scope, expires_at, absolute_expires_at, last_used_at)
		 VALUES('hash-v24-refresh', 'cli-direct', 't1', 'route-mcp', 'mcp:tools offline_access', '2099-01-01T00:00:00Z', '2099-06-01T00:00:00Z', '` + now + `')`,
	}
	for _, stmt := range seedStmts {
		if _, err := raw.Exec(stmt); err != nil {
			raw.Close()
			t.Fatalf("seed V24 failed (%s): %v", stmt, err)
		}
	}

	// Verify interrupted V25 migration rolls back cleanly (leaves schema at V24,
	// no partial table).
	brokenV25 := schemaV25 + "\nALTER TABLE nonexistent_table_for_rollback ADD COLUMN bad TEXT;"
	if err := applyMigration(raw, 25, brokenV25); err == nil {
		raw.Close()
		t.Fatal("expected broken V25 migration to fail and roll back")
	}
	var vBefore int
	if err := raw.QueryRow(`SELECT MAX(v) FROM schema_version`).Scan(&vBefore); err != nil || vBefore != 24 {
		raw.Close()
		t.Fatalf("after rolled-back V25, schema_version=%d err=%v (want 24)", vBefore, err)
	}
	var polTbl int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='authz_publication_policies'`).Scan(&polTbl); err != nil || polTbl != 0 {
		raw.Close()
		t.Fatalf("rolled-back V25 left authz_publication_policies behind: count=%d err=%v", polTbl, err)
	}
	raw.Close()

	// Run real Open() to migrate V24 -> V25.
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open(v24 -> v25): %v", err)
	}
	var vAfter int
	if err := db.SQL().QueryRow(`SELECT MAX(v) FROM schema_version`).Scan(&vAfter); err != nil || vAfter != SchemaVersion {
		db.Close()
		t.Fatalf("schema version after Open=%d err=%v (want %d)", vAfter, err, SchemaVersion)
	}

	// Verify authz_publication_policies exists and starts empty (conservative default).
	var polCount int
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM authz_publication_policies`).Scan(&polCount); err != nil || polCount != 0 {
		db.Close()
		t.Fatalf("authz_publication_policies count=%d err=%v (want 0)", polCount, err)
	}

	// Verify every migrated grant has conservative 'mcp:tools offline_access'
	// and ZERO implicit ocliv:write grants.
	rows, err := db.SQL().Query(`SELECT client_id, status, skip_pairing, allowed_scopes FROM authz_grants ORDER BY client_id`)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	grants := map[string]struct {
		status      string
		skipPairing int
		scopes      string
	}{}
	for rows.Next() {
		var cid, st, sc string
		var sp int
		if err := rows.Scan(&cid, &st, &sp, &sc); err != nil {
			rows.Close()
			db.Close()
			t.Fatal(err)
		}
		if strings.Contains(sc, "ocliv:write") || strings.Contains(sc, "ocliv:read") {
			rows.Close()
			db.Close()
			t.Fatalf("migrated grant %s unexpectedly received management scope %q", cid, sc)
		}
		if sc != "mcp:tools offline_access" {
			rows.Close()
			db.Close()
			t.Fatalf("migrated grant %s allowed_scopes=%q, want 'mcp:tools offline_access'", cid, sc)
		}
		grants[cid] = struct {
			status      string
			skipPairing int
			scopes      string
		}{st, sp, sc}
	}
	rows.Close()
	if len(grants) != 3 ||
		grants["cli-ordinary"].status != "active" ||
		grants["cli-direct"].status != "active" || grants["cli-direct"].skipPairing != 1 ||
		grants["cli-revoked"].status != "revoked" {
		db.Close()
		t.Fatalf("unexpected migrated grant set: %+v", grants)
	}

	// Verify pending consent, opaque refresh, and revoked client survived intact.
	var pendingConsent int
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM authz_consent WHERE challenge='ch-pending-v24' AND decision='pending' AND consumed_at IS NULL`).Scan(&pendingConsent); err != nil || pendingConsent != 1 {
		db.Close()
		t.Fatalf("pending consent lost during V25 migration: n=%d err=%v", pendingConsent, err)
	}
	var refreshCount int
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM authz_opaque_refresh WHERE token_hash='hash-v24-refresh' AND revoked_at IS NULL`).Scan(&refreshCount); err != nil || refreshCount != 1 {
		db.Close()
		t.Fatalf("opaque refresh lost during V25 migration: n=%d err=%v", refreshCount, err)
	}
	var revokedCli int
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM authz_clients WHERE id='cli-revoked' AND revoked_at IS NOT NULL`).Scan(&revokedCli); err != nil || revokedCli != 1 {
		db.Close()
		t.Fatalf("revoked client lost during V25 migration: n=%d err=%v", revokedCli, err)
	}
	db.Close()

	// Verify reopen idempotency.
	db2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen V25 idempotency failed: %v", err)
	}
	defer db2.Close()
	var vReopen int
	if err := db2.SQL().QueryRow(`SELECT MAX(v) FROM schema_version`).Scan(&vReopen); err != nil || vReopen != SchemaVersion {
		t.Fatalf("reopen schema version=%d err=%v (want %d)", vReopen, err, SchemaVersion)
	}
}
