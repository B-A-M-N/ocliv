package relay

import (
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/store"
)

// OCL-R28-014 qualification: agent-credential snapshot binding and restore
// preflight policy. Each case seeds a live DB, snapshots it, mutates live
// (or seeds the snapshot), and asserts the rollback guard's verdict.
func TestAgentCredentialRestorePreflightMatrix(t *testing.T) {
	now := time.Now().UTC()
	iso := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339Nano) }
	exec := func(t *testing.T, db *store.DB, sql string, args ...any) {
		t.Helper()
		if _, err := db.SQL().Exec(sql, args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	t.Run("reassociation to different owner key is refused", func(t *testing.T) {
		dir := t.TempDir()
		db := backupTestDB(t, dir)
		enrollTestKey(t, db.SQL(), "key-1", "tenant-1")
		exec(t, db, `INSERT INTO authz_agent_credentials(id, client_id, tenant_id, route_id, owner_key_id, label, secret_hash, created_at, expires_at)
			VALUES('ak_x','cli_x','tenant-1','r-route1','key-1','','deadbeef',?,?)`, iso(0), iso(24*time.Hour))
		backup, err := openRevocationsForTest(t, db)
		if err != nil {
			t.Fatal(err)
		}
		// Live changed the issuing owner key under the same credential id.
		exec(t, db, `UPDATE authz_agent_credentials SET owner_key_id='key-other' WHERE id='ak_x'`)
		live, err := openRevocationsForTest(t, db)
		if err != nil {
			t.Fatal(err)
		}
		missing := rollbackDiff(live, backup)
		if len(missing) == 0 || missing[0] != "authz-agent-credential-binding:ak_x" {
			t.Fatalf("owner-key reassociation must be refused, got %v", missing)
		}
	})

	t.Run("reassociation to different client is refused", func(t *testing.T) {
		dir := t.TempDir()
		db := backupTestDB(t, dir)
		enrollTestKey(t, db.SQL(), "key-1", "tenant-1")
		exec(t, db, `INSERT INTO authz_agent_credentials(id, client_id, tenant_id, route_id, owner_key_id, label, secret_hash, created_at, expires_at)
			VALUES('ak_x','cli_x','tenant-1','r-route1','key-1','','deadbeef',?,?)`, iso(0), iso(24*time.Hour))
		backup, err := openRevocationsForTest(t, db)
		if err != nil {
			t.Fatal(err)
		}
		exec(t, db, `UPDATE authz_agent_credentials SET client_id='cli_evil' WHERE id='ak_x'`)
		live, err := openRevocationsForTest(t, db)
		if err != nil {
			t.Fatal(err)
		}
		missing := rollbackDiff(live, backup)
		if len(missing) == 0 || missing[0] != "authz-agent-credential-binding:ak_x" {
			t.Fatalf("client reassociation must be refused, got %v", missing)
		}
	})

	t.Run("malformed expires_at fails snapshot collection", func(t *testing.T) {
		dir := t.TempDir()
		db := backupTestDB(t, dir)
		enrollTestKey(t, db.SQL(), "key-1", "tenant-1")
		exec(t, db, `INSERT INTO authz_agent_credentials(id, client_id, tenant_id, route_id, owner_key_id, label, secret_hash, created_at, expires_at)
			VALUES('ak_x','cli_x','tenant-1','r-route1','key-1','','deadbeef',?,'not-a-timestamp')`, iso(0))
		if _, err := readRevocations(db.SQL()); err == nil {
			t.Fatal("malformed expires_at must fail snapshot collection")
		}
	})

	t.Run("backup-only revoked credential is a tombstone and allowed", func(t *testing.T) {
		dir := t.TempDir()
		db := backupTestDB(t, dir)
		enrollTestKey(t, db.SQL(), "key-1", "tenant-1")
		exec(t, db, `INSERT INTO authz_agent_credentials(id, client_id, tenant_id, route_id, owner_key_id, label, secret_hash, created_at, expires_at, revoked_at)
			VALUES('ak_dead','cli_d','tenant-1','r-route1','key-1','','deadbeef',?,?,?)`, iso(0), iso(24*time.Hour), iso(1*time.Hour))
		backup, err := openRevocationsForTest(t, db)
		if err != nil {
			t.Fatal(err)
		}
		live, err := openRevocationsForTest(t, db)
		if err != nil {
			t.Fatal(err)
		}
		if missing := rollbackDiff(live, backup); len(missing) != 0 {
			t.Fatalf("backup-only revoked tombstone must be allowed, got %v", missing)
		}
	})

	t.Run("backup-only active credential is refused", func(t *testing.T) {
		dir := t.TempDir()
		db := backupTestDB(t, dir)
		enrollTestKey(t, db.SQL(), "key-1", "tenant-1")
		exec(t, db, `INSERT INTO authz_agent_credentials(id, client_id, tenant_id, route_id, owner_key_id, label, secret_hash, created_at, expires_at)
			VALUES('ak_alive','cli_a','tenant-1','r-route1','key-1','','deadbeef',?,?)`, iso(0), iso(24*time.Hour))
		backup, err := openRevocationsForTest(t, db)
		if err != nil {
			t.Fatal(err)
		}
		// The credential is deleted from live after the snapshot (no delete
		// path exists today; this exercises the defensive preflight).
		exec(t, db, `DELETE FROM authz_agent_credentials WHERE id='ak_alive'`)
		live, err := openRevocationsForTest(t, db)
		if err != nil {
			t.Fatal(err)
		}
		missing := rollbackDiff(live, backup)
		if len(missing) == 0 || missing[0] != "authz-agent-credential-backup-only-active:ak_alive" {
			t.Fatalf("backup-only active credential must be refused, got %v", missing)
		}
	})

	t.Run("backup-only expired credential grants nothing and is allowed", func(t *testing.T) {
		dir := t.TempDir()
		db := backupTestDB(t, dir)
		enrollTestKey(t, db.SQL(), "key-1", "tenant-1")
		exec(t, db, `INSERT INTO authz_agent_credentials(id, client_id, tenant_id, route_id, owner_key_id, label, secret_hash, created_at, expires_at)
			VALUES('ak_old','cli_o','tenant-1','r-route1','key-1','','deadbeef',?,?)`, iso(-48*time.Hour), iso(-24*time.Hour))
		backup, err := openRevocationsForTest(t, db)
		if err != nil {
			t.Fatal(err)
		}
		live, err := openRevocationsForTest(t, db)
		if err != nil {
			t.Fatal(err)
		}
		if missing := rollbackDiff(live, backup); len(missing) != 0 {
			t.Fatalf("backup-only expired credential must be allowed, got %v", missing)
		}
	})

	t.Run("restore may not re-extend a shortened lifetime", func(t *testing.T) {
		dir := t.TempDir()
		db := backupTestDB(t, dir)
		enrollTestKey(t, db.SQL(), "key-1", "tenant-1")
		exec(t, db, `INSERT INTO authz_agent_credentials(id, client_id, tenant_id, route_id, owner_key_id, label, secret_hash, created_at, expires_at)
			VALUES('ak_x','cli_x','tenant-1','r-route1','key-1','','deadbeef',?,?)`, iso(0), iso(72*time.Hour))
		backup, err := openRevocationsForTest(t, db)
		if err != nil {
			t.Fatal(err)
		}
		exec(t, db, `UPDATE authz_agent_credentials SET expires_at=? WHERE id='ak_x'`, iso(24*time.Hour))
		live, err := openRevocationsForTest(t, db)
		if err != nil {
			t.Fatal(err)
		}
		missing := rollbackDiff(live, backup)
		if len(missing) == 0 || missing[0] != "authz-agent-credential-expiry:ak_x" {
			t.Fatalf("expiry re-extension must be refused, got %v", missing)
		}
	})
}

// openRevocationsForTest opens the database read-only and collects the
// revocation snapshot.
func openRevocationsForTest(t *testing.T, db *store.DB) (*revocationSet, error) {
	t.Helper()
	return readRevocations(db.SQL())
}
