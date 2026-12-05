package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/B-A-M-N/ocliv/internal/config"
)

// RemovalTombstonePhase models the explicit crash-safe progression of a
// service removal or forget-local operation (OCL-R11-004). Only
// RECORD_DELETION_COMMITTED and CLEANUP_PENDING authorize artifact cleanup.
type RemovalTombstonePhase string

const (
	TombstoneAdmitted          RemovalTombstonePhase = "REMOVAL_ADMITTED"
	TombstoneRemoteRemoved     RemovalTombstonePhase = "REMOTE_AUTHORITY_REMOVED"
	TombstoneLocalStopped      RemovalTombstonePhase = "LOCAL_RUNTIME_STOPPED"
	TombstoneDeletionCommitted RemovalTombstonePhase = "RECORD_DELETION_COMMITTED"
	TombstoneCleanupPending    RemovalTombstonePhase = "CLEANUP_PENDING"
	TombstoneComplete          RemovalTombstonePhase = "COMPLETE"
)

// RemovalTombstone records durable cleanup ownership bound to an immutable
// ServiceID and admitted RemovalOperationID across remote revocation, local
// shutdown, DeleteCAS, and artifact cleanup (OCL-R10-009, OCL-R11-003..005).
type RemovalTombstone struct {
	OperationKind      string                `json:"operation_kind"` // "remove" | "forget_local"
	Phase              RemovalTombstonePhase `json:"phase"`
	ServiceID          string                `json:"service_id"`
	ServiceName        string                `json:"service_name"`
	Profile            string                `json:"profile"`
	RemovalOperationID string                `json:"removal_operation_id"`
	EnvPath            string                `json:"env_path,omitempty"`
	LocalStopped       bool                  `json:"local_stopped"`
	RemoteRemoved      bool                  `json:"remote_removed"`
	CreatedAt          string                `json:"created_at"`
}

func removalTombstoneDir(profile string) (string, error) {
	rtDir, err := runtimeDirForProfile(profile)
	if err != nil {
		return "", err
	}
	tDir := filepath.Join(rtDir, "removal-tombstones")
	if err := os.MkdirAll(tDir, 0o700); err != nil {
		return "", err
	}
	return tDir, nil
}

func writeRemovalTombstone(t RemovalTombstone) (string, error) {
	if t.ServiceName == "" || t.RemovalOperationID == "" {
		return "", fmt.Errorf("removal tombstone requires service_name and removal_operation_id")
	}
	if t.Profile == "" {
		t.Profile = config.ActiveProfile()
	}
	if t.Phase == "" {
		t.Phase = TombstoneAdmitted
	}
	dir, err := removalTombstoneDir(t.Profile)
	if err != nil {
		return "", err
	}
	key := t.ServiceID
	if key == "" {
		key = t.ServiceName + "-" + t.RemovalOperationID
	}
	p := filepath.Join(dir, key+".json")
	raw, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".tomb-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, p); err != nil {
		return "", err
	}
	return p, nil
}

// isAuthorizedTombstoneEnvPath validates that envPath loaded from a tombstone
// belongs strictly to the expected profile and service env namespace (never
// trusting arbitrary paths from JSON, OCL-R11-004).
func isAuthorizedTombstoneEnvPath(t RemovalTombstone, envPath string) bool {
	if envPath == "" || t.ServiceName == "" {
		return false
	}
	expected, err := serviceEnvPath(config.ServiceRecord{
		Name:    t.ServiceName,
		Profile: t.Profile,
	})
	if err != nil || expected == "" {
		return false
	}
	return filepath.Clean(envPath) == filepath.Clean(expected)
}

// executeRemovalTombstoneCleanupLocked performs ownership-safe artifact cleanup
// while ALREADY holding the per-service operation lock (OCL-R11-004):
//   - Refuses cleanup unless Phase is RECORD_DELETION_COMMITTED or CLEANUP_PENDING.
//   - Refuses cleanup if the original ServiceID is still live in store.
//   - Protects any replacement service reusing ServiceName (different ServiceID)
//     for BOTH the env file AND runtime evidence files (via ServiceID-checked
//     deletion under the evidence flock).
func executeRemovalTombstoneCleanupLocked(tombPath string, t RemovalTombstone, store *config.ServiceStore) error {
	if t.Phase != TombstoneDeletionCommitted && t.Phase != TombstoneCleanupPending {
		// Crash occurred BEFORE DeleteCAS committed; do NOT delete artifacts of a
		// service whose record deletion never committed (OCL-R11-004).
		return nil
	}
	var liveRec config.ServiceRecord
	var liveExists bool
	if store != nil {
		r, ok, err := store.Get(t.ServiceName)
		if err != nil {
			return fmt.Errorf("reload service %q before tombstone cleanup: %w", t.ServiceName, err)
		}
		liveRec = r
		liveExists = ok
	}
	if liveExists {
		liveID := ""
		if liveRec.Identity != nil {
			liveID = liveRec.Identity.ServiceID
		}
		if t.ServiceID == "" || liveID == t.ServiceID {
			// Original service record is STILL live; refuse destructive cleanup!
			return fmt.Errorf("refusing tombstone cleanup for %q (service_id=%q): service record still exists", t.ServiceName, t.ServiceID)
		}
		// A replacement service B with a DIFFERENT ServiceID now owns ServiceName.
		// Protect B's env file (which shares the name-derived path) completely,
		// and only remove runtime evidence files if they still carry OLD ServiceID!
		t.EnvPath = ""
	}

	var firstErr error
	if t.EnvPath != "" {
		if isAuthorizedTombstoneEnvPath(t, t.EnvPath) {
			if rerr := os.Remove(t.EnvPath); rerr != nil && !os.IsNotExist(rerr) {
				firstErr = fmt.Errorf("cleanup env file %s (service_id=%s op=%s): %w", t.EnvPath, t.ServiceID, t.RemovalOperationID, rerr)
			}
		}
	}
	// Ownership-checked runtime evidence cleanup (never blind os.Remove, OCL-R11-004).
	for _, role := range []string{runtimeRolePublisher, runtimeRoleBackend} {
		if rerr := removeRuntimeConfigEvidenceForServiceID(t.Profile, t.ServiceName, role, t.ServiceID); rerr != nil && firstErr == nil {
			firstErr = fmt.Errorf("cleanup %s runtime evidence (service_id=%s op=%s): %w", role, t.ServiceID, t.RemovalOperationID, rerr)
		}
	}
	if firstErr != nil {
		return firstErr
	}
	if rerr := os.Remove(tombPath); rerr != nil && !os.IsNotExist(rerr) {
		return fmt.Errorf("remove completed tombstone %s: %w", tombPath, rerr)
	}
	return nil
}

// reconcilePendingRemovalTombstones retries outstanding removal tombstones for
// profile, acquiring each service's per-service operation lock before reloading
// authoritative state and performing ownership-safe cleanup (OCL-R11-003,
// OCL-R11-004). Wired into production reconciliation and service management
// entry points.
func reconcilePendingRemovalTombstones(profile string, store *config.ServiceStore) error {
	if profile == "" {
		profile = config.ActiveProfile()
	}
	dir, err := removalTombstoneDir(profile)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var firstErr error
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		tp := filepath.Join(dir, ent.Name())
		raw, rerr := os.ReadFile(tp)
		if rerr != nil {
			continue
		}
		var hint RemovalTombstone
		if jerr := json.Unmarshal(raw, &hint); jerr != nil {
			continue
		}
		if hint.ServiceName == "" || hint.RemovalOperationID == "" {
			continue
		}
		lockProfile := hint.Profile
		if lockProfile == "" {
			lockProfile = profile
		}
		// OCL-R13-012: Perform tombstone reload, authoritative service lookup,
		// phase advancement, and ownership-checked cleanup ENTIRELY inside the
		// per-service operation lock rather than acting on a pre-lock snapshot.
		lerr := withServiceOperationLock(lockProfile, hint.ServiceName, func() error {
			freshRaw, rrErr := os.ReadFile(tp)
			if rrErr != nil {
				if os.IsNotExist(rrErr) {
					return nil
				}
				return rrErr
			}
			var t RemovalTombstone
			if jerr := json.Unmarshal(freshRaw, &t); jerr != nil {
				return fmt.Errorf("corrupt removal tombstone %s: %w", tp, jerr)
			}
			if t.ServiceName != hint.ServiceName || t.RemovalOperationID == "" {
				return nil
			}
			if t.Profile == "" {
				t.Profile = lockProfile
			}
			// OCL-R12-006 / OCL-R13-012: LOCAL_RUNTIME_STOPPED is persisted
			// immediately before DeleteCAS. Revalidate under lock whether the
			// service record is now absent or replaced by a different ServiceID,
			// and advance phase under lock before cleanup.
			if t.Phase == TombstoneLocalStopped || t.Phase == TombstoneRemoteRemoved || t.Phase == TombstoneAdmitted {
				if store == nil || t.Phase != TombstoneLocalStopped {
					return nil
				}
				live, exists, gerr := store.Get(t.ServiceName)
				if gerr != nil {
					return gerr
				}
				liveID := ""
				if exists && live.Identity != nil {
					liveID = live.Identity.ServiceID
				}
				if exists && (t.ServiceID == "" || liveID == t.ServiceID) {
					return nil // original record still live: deletion did not commit
				}
				t.Phase = TombstoneDeletionCommitted
				if _, werr := writeRemovalTombstone(t); werr != nil {
					return werr
				}
			}
			return executeRemovalTombstoneCleanupLocked(tp, t, store)
		})
		if lerr != nil && firstErr == nil {
			firstErr = lerr
		}
	}
	return firstErr
}

// pendingRemovalTombstoneCount reports outstanding cleanup obligations for
// operator visibility (OCL-R12-008).
func pendingRemovalTombstoneCount(profile string) int {
	dir, err := removalTombstoneDir(profile)
	if err != nil {
		return 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	return n
}

// reportRemovalTombstoneRecovery runs a profile-level cleanup pass and surfaces
// failures and remaining counts on stderr instead of discarding them.
func reportRemovalTombstoneRecovery(profile string, store *config.ServiceStore) {
	if err := reconcilePendingRemovalTombstones(profile, store); err != nil {
		fmt.Fprintf(os.Stderr, "warning: removal cleanup recovery incomplete: %v\n", err)
	}
	if n := pendingRemovalTombstoneCount(profile); n > 0 {
		fmt.Fprintf(os.Stderr, "warning: %d removal cleanup record(s) outstanding\n", n)
	}
}
