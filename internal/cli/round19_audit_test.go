package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/identity"
	"github.com/B-A-M-N/ocliv/internal/secfile"
	"github.com/B-A-M-N/ocliv/internal/setup"
)

// TestAuditR19_OCL008_LocalAttachmentMustCorrelateWithLiveRelaySession verifies
// that stale local attachment evidence (mismatched generation or key) MUST NOT
// satisfy AttachmentVerified merely because the relay has some live session.
func TestAuditR19_OCL008_LocalAttachmentMustCorrelateWithLiveRelaySession(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("OCLIV_PROFILE", "default")

	store, err := openServices()
	if err != nil {
		t.Fatal(err)
	}
	const svcName = "r19-corr-svc"
	const newKey = "key-r19-live"
	rec := config.ServiceRecord{
		Name:             svcName,
		Type:             "mcp",
		LocalURL:         "http://127.0.0.1:3000/mcp",
		RelayURL:         "https://relay.example.test",
		Profile:          "default",
		DesiredState:     config.DesiredEnabled,
		ConfigGeneration: 2,
		Revision:         1,
		PublicationID:    "pub-r19-1",
		PublicURL:        "https://relay.example.test/r/pub-r19-1/mcp",
		Identity:         &config.HostedServiceIdentity{ServiceID: "svc-r19-1", OwnerKeyID: newKey},
		Reconcile: &config.ReconcileStatus{
			OperationID:   "op-r19-rot",
			OperationKind: "key_rotate",
			Phase:         config.RebindPhaseAwaitingProof,
			IntendedKeyID: newKey,
		},
	}
	if err := store.Put(rec); err != nil {
		t.Fatal(err)
	}
	stored, _, _ := store.Get(svcName)
	digest, err := computeServiceConfigDigestStrict(stored, "")
	if err != nil {
		t.Fatal(err)
	}
	startID, err := readProcessStartID(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	evPath, err := runtimeEvidencePath("default", svcName, runtimeRolePublisher)
	if err != nil {
		t.Fatal(err)
	}
	writeEv := func(gen uint64) {
		raw, _ := json.MarshalIndent(RuntimeConfigEvidence{
			SchemaVersion:             currentEvidenceSchemaVersion,
			ServiceID:                 "svc-r19-1",
			ServiceName:               svcName,
			Profile:                   "default",
			Role:                      runtimeRolePublisher,
			PublicationID:             "pub-r19-1",
			ConfigGeneration:          2,
			ConfigDigest:              digest,
			PID:                       os.Getpid(),
			ProcessStartID:            startID,
			LoadedKeyID:               newKey,
			AuthenticatedSessionKeyID: newKey,
			SessionID:                 "sess-lease-1-g9",
			SessionGeneration:         gen,
			AttachmentConfirmedAt:     time.Now().UTC().Format(time.RFC3339Nano),
			RuntimeInstance:           "inst-r19",
			ObservedAt:                time.Now().UTC().Format(time.RFC3339Nano),
		}, "", "  ")
		if err := secfile.WriteAtomic(evPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	k, _ := identity.Generate()
	// Relay reports live session with LeaseID=lease-1, Generation=9, SessionID=sess-lease-1-g9, AgentKeyID=newKey.
	pubPayload := `{"publications":[{"route_id":"pub-r19-1","lease_id":"lease-1","owner_key_id":"` + newKey + `","publication_state":"ACTIVE","desired_enabled":true,"session_live":true,"session_evidence":{"lease_id":"lease-1","session_id":"sess-lease-1-g9","generation":9,"agent_key_id":"` + newKey + `","session_live":true},"lease_state":"ACTIVE","admission":"READY","url":"https://relay.example.test/r/pub-r19-1/mcp","state_generation":2}]}`
	ops := serviceOps{
		mgmtCall: func(string, *identity.KeyPair, string, string, string) (int, []byte, error) {
			return http.StatusOK, []byte(pubPayload), nil
		},
		probeLoc: func(string, time.Duration) error { return nil },
		probePub: func(string, time.Duration) (int, error) { return http.StatusUnauthorized, nil },
	}

	// Local evidence has stale generation 4 != relay live generation 9 -> MUST NOT verify!
	writeEv(4)
	repStale := inspectServiceStatus(stored, k, newKey, ops)
	if repStale.AttachmentVerified {
		t.Fatalf("OCL-R19-008 violated: stale local session generation 4 verified against relay generation 9: %+v", repStale)
	}

	// Local evidence matches relay live generation 9 -> MUST verify!
	writeEv(9)
	repMatch := inspectServiceStatus(stored, k, newKey, ops)
	if !repMatch.AttachmentVerified {
		t.Fatalf("expected AttachmentVerified=true when local (key, generation) matches relay session_evidence: %+v", repMatch)
	}
}

// TestAuditR19_OCL009_UnregisterBoundToImmutableRegistrationIdentity verifies
// that calling an older registration's cleanup callback after a newer
// registration took over activePublisherCtx does NOT clear the newer
// registration's attachment evidence.
func TestAuditR19_OCL009_UnregisterBoundToImmutableRegistrationIdentity(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("OCLIV_PROFILE", "default")

	const svcName = "r19-unreg-svc"
	evPath, err := runtimeEvidencePath("default", svcName, runtimeRolePublisher)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.MarshalIndent(RuntimeConfigEvidence{
		SchemaVersion:             currentEvidenceSchemaVersion,
		ServiceName:               svcName,
		Profile:                   "default",
		Role:                      runtimeRolePublisher,
		RuntimeInstance:           "inst-new",
		PID:                       os.Getpid(),
		LoadedKeyID:               "key-new",
		AuthenticatedSessionKeyID: "key-new",
		SessionID:                 "sess-new",
		SessionGeneration:         12,
		AttachmentConfirmedAt:     time.Now().UTC().Format(time.RFC3339Nano),
		ObservedAt:                time.Now().UTC().Format(time.RFC3339Nano),
	}, "", "  ")
	if err := secfile.WriteAtomic(evPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	unregOld := registerActivePublisherEvidence("default", svcName, "inst-old", "key-old")
	unregNew := registerActivePublisherEvidence("default", svcName, "inst-new", "key-new")
	defer unregNew()

	// Invoking the older registration's cleanup MUST NOT touch inst-new!
	unregOld()
	ev, ok := readRuntimeEvidenceFileRaw(evPath)
	if !ok || ev.AuthenticatedSessionKeyID != "key-new" || ev.SessionID != "sess-new" {
		t.Fatalf("OCL-R19-009 violated: old unregister cleared newer registration's evidence: %+v", ev)
	}
}

// TestAuditR19_OCL010_011_012_SetupDigestFailClosedAndMonotonicOrder verifies:
//   - Missing rendered/installed digests fail closed (OCL-R19-010, OCL-R19-011).
//   - PlanBootstrap follows SYSTEM_INSTALLED -> RELAY_READY -> EDGE_READY
//     monotonically for BOTH non-Unix and Unix-edge topologies (OCL-R19-012).
func TestAuditR19_OCL010_011_012_SetupDigestFailClosedAndMonotonicOrder(t *testing.T) {
	dir := t.TempDir()
	// Missing file must return an error from computeRenderedArtifactDigests.
	if _, err := computeRenderedArtifactDigests(dir); err == nil {
		t.Fatal("expected computeRenderedArtifactDigests to fail when artifacts are missing")
	}
	for _, f := range []string{"Caddyfile", "relay.env", "ocliv-relay.service"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("data-"+f+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Missing digest in ArtifactDigests must fail closed (never fall back to os.Stat).
	stMissingDigest := setupState{
		OutDir:          dir,
		ArtifactDigests: map[string]string{"Caddyfile": "abc"}, // missing relay.env & unit
		StageEvidence:   map[string]string{stageArtifactsRendered: dir},
	}
	if revalidateStage(stMissingDigest)(stageArtifactsRendered) {
		t.Fatal("OCL-R19-010 violated: missing artifact digest passed ARTIFACTS_RENDERED revalidation")
	}

	// Missing installed relay.env digest must fail closed (OCL-R19-011).
	stMissingInst := setupState{
		InstalledArtifactDigests: map[string]string{"Caddyfile": "abc", "ocliv-relay.service": "def"},
		StageEvidence:            map[string]string{stageSystemInstalled: "2026-11-26T00:00:00Z"},
	}
	if revalidateStage(stMissingInst)(stageSystemInstalled) {
		t.Fatal("OCL-R19-011 violated: missing installed relay.env digest passed SYSTEM_INSTALLED revalidation")
	}

	// Both non-Unix and Unix-edge PlanBootstrap must follow monotonic order (OCL-R19-012).
	for _, sock := range []string{"", "/run/ocliv/edge.sock"} {
		steps, block := setup.PlanBootstrap(setup.BootstrapEnv{
			AsRoot: true, CaddyPresent: true, Path: setup.PathDirectV4,
			Hostname: "lab.example.test", DeployDir: dir, DataDir: "/var/lib/ocliv",
			EdgeSocket: sock,
		})
		if block != "" {
			t.Fatalf("sock=%q blocked: %s", sock, block)
		}
		unitIdx, relayIdx, caddyIdx := -1, -1, -1
		for i, s := range steps {
			switch s.Title {
			case "install systemd unit":
				unitIdx = i
			case "enable and start relay":
				relayIdx = i
			case "activate and reload Caddy":
				caddyIdx = i
			}
		}
		if !(unitIdx >= 0 && unitIdx < relayIdx && relayIdx < caddyIdx) {
			t.Fatalf("OCL-R19-012 violated for sock=%q: expected unit < relay < caddy, got unit=%d relay=%d caddy=%d",
				sock, unitIdx, relayIdx, caddyIdx)
		}
	}
}
