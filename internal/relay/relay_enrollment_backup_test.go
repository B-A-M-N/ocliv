package relay

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/store"
)

// TestBackupRestoreRefusesEnrollmentRollbackAndResetAuthorityInvalidates
// verifies OCL-ENR-010:
//  1. Restoring a backup where an enrollment was still OPEN over a live DB
//     where it was REDEEMED or REVOKED is refused.
//  2. Restoring with --reset-authority invalidates all V27 enrollments and
//     deletes all provisional candidates.
func TestBackupRestoreRefusesEnrollmentRollbackAndResetAuthorityInvalidates(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "ocliv.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	tenant, routeID, ownerKey := "t-bak", "rt-bak-1", "key-bak1234567890"
	_, _ = db.SQL().Exec(`INSERT INTO tenants(id, status, created_at) VALUES(?,?,?)`, tenant, "active", nowStr)
	_, _ = db.SQL().Exec(`INSERT INTO agent_keys(id, tenant_id, ed25519_public, status, created_at) VALUES(?,?,?,?,?)`, ownerKey, tenant, []byte("pub"), "active", nowStr)
	_, _ = db.SQL().Exec(
		`INSERT INTO mcp_publications(route_id, external_host, lease_id, profile, pub_name, tenant_id, owner_key_id, created_at, updated_at, verified_at, desired_enabled)
		 VALUES(?,?,NULL,?,?,?,?,?,?,?,1)`,
		routeID, "stage.example.org", "managed-oauth", "bak", tenant, ownerKey, nowStr, nowStr, nowStr,
	)

	st := authz.NewSQLStore(db.SQL())
	auth := authz.PublicationMutationAuthority{TenantID: tenant, RouteID: routeID, OwnerKeyID: ownerKey}
	enrID, _, capHash, err := authz.MintEnrollmentCapability()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if err := st.CreateEnrollmentAuthorized(auth, authz.Enrollment{
		ID: enrID, CapHash: capHash, AllowedScopes: []string{"mcp:tools"}, CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("create enrollment: %v", err)
	}

	// Take backup while enrollment is OPEN (no candidates yet, isolating enrollment rollback detection).
	bakPath := filepath.Join(dir, "backup-open.db")
	if err := BackupState(db, bakPath); err != nil {
		t.Fatalf("BackupState: %v", err)
	}

	// Revoke the open enrollment directly (no candidates) so authz-enrollment-state is the sole rollback item.
	if _, err := st.RevokeEnrollmentAuthorized(auth, enrID, now); err != nil {
		t.Fatalf("revoke enrollment: %v", err)
	}
	_ = db.Close()

	// 1. Guarded restore without --reset-authority MUST refuse rollback (revoked -> open).
	if err := RestoreState(dir, bakPath, false, true); err == nil || !strings.Contains(err.Error(), "authz-enrollment-state:") {
		t.Fatalf("expected enrollment rollback refusal naming authz-enrollment-state, got: %v", err)
	}

	// 2. Restore with --reset-authority MUST succeed and leave 0 active enrollments and 0 candidates.
	if err := RestoreState(dir, bakPath, true, true); err != nil {
		t.Fatalf("RestoreState(--reset-authority): %v", err)
	}
	db2, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen after reset-authority: %v", err)
	}
	defer db2.Close()
	var activeEnr, candCount int
	_ = db2.SQL().QueryRow(`SELECT COUNT(*) FROM authz_enrollments WHERE state <> 'revoked' OR revoked_at IS NULL`).Scan(&activeEnr)
	_ = db2.SQL().QueryRow(`SELECT COUNT(*) FROM authz_enrollment_candidates`).Scan(&candCount)
	if activeEnr != 0 || candCount != 0 {
		t.Fatalf("after --reset-authority: activeEnr=%d candCount=%d, want 0 and 0", activeEnr, candCount)
	}
}
