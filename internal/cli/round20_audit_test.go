package cli

import (
	"encoding/json"
	"errors"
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

// TestAuditR20_OCL005_006_CompleteAttachmentCorrelationMatrix verifies the
// entire 7-row Round 20 attachment correlation matrix:
//  1. Matching (lease, key, gen, session_id) -> Verified
//  2. Stale generation -> Unverified
//  3. Different lease with same key & generation -> Unverified
//  4. Different session ID with same key, lease & generation -> Unverified
//  5. Missing relay session_evidence (older relay) -> LocalAttachmentObserved=true,
//     AttachmentVerified=false, while ordinary transport remains connected
//  6. Relay unavailable -> Unverified
//  7. No live session -> Unverified
func TestAuditR20_OCL005_006_CompleteAttachmentCorrelationMatrix(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("OCLIV_PROFILE", "default")

	store, err := openServices()
	if err != nil {
		t.Fatal(err)
	}
	const svcName = "r20-matrix-svc"
	const keyID = "key-r20-exact"
	rec := config.ServiceRecord{
		Name:             svcName,
		Type:             "mcp",
		LocalURL:         "http://127.0.0.1:3000/mcp",
		RelayURL:         "https://relay.example.test",
		Profile:          "default",
		DesiredState:     config.DesiredEnabled,
		ConfigGeneration: 2,
		Revision:         1,
		PublicationID:    "pub-r20",
		PublicURL:        "https://relay.example.test/r/pub-r20/mcp",
		Identity:         &config.HostedServiceIdentity{ServiceID: "svc-r20", OwnerKeyID: keyID},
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
	writeLocal := func(sessID string, gen uint64) {
		raw, _ := json.MarshalIndent(RuntimeConfigEvidence{
			SchemaVersion:             currentEvidenceSchemaVersion,
			ServiceID:                 "svc-r20",
			ServiceName:               svcName,
			Profile:                   "default",
			Role:                      runtimeRolePublisher,
			PublicationID:             "pub-r20",
			ConfigGeneration:          2,
			ConfigDigest:              digest,
			PID:                       os.Getpid(),
			ProcessStartID:            startID,
			LoadedKeyID:               keyID,
			AuthenticatedSessionKeyID: keyID,
			SessionID:                 sessID,
			SessionGeneration:         gen,
			AttachmentConfirmedAt:     time.Now().UTC().Format(time.RFC3339Nano),
			RuntimeInstance:           "inst-r20",
			ObservedAt:                time.Now().UTC().Format(time.RFC3339Nano),
		}, "", "  ")
		if err := secfile.WriteAtomic(evPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	k, _ := identity.Generate()
	makeOps := func(payload string, callErr error) serviceOps {
		return serviceOps{
			mgmtCall: func(string, *identity.KeyPair, string, string, string) (int, []byte, error) {
				if callErr != nil {
					return 0, nil, callErr
				}
				return http.StatusOK, []byte(payload), nil
			},
			probeLoc: func(string, time.Duration) error { return nil },
			probePub: func(string, time.Duration) (int, error) { return http.StatusUnauthorized, nil },
		}
	}

	writeLocal("sess-lease-A-g5", 5)

	// 1. Exact match -> Verified.
	pMatch := `{"publications":[{"route_id":"pub-r20","lease_id":"lease-A","owner_key_id":"` + keyID + `","publication_state":"ACTIVE","desired_enabled":true,"session_live":true,"session_evidence":{"lease_id":"lease-A","session_id":"sess-lease-A-g5","generation":5,"agent_key_id":"` + keyID + `","session_live":true},"lease_state":"ACTIVE","admission":"READY","url":"https://relay.example.test/r/pub-r20/mcp","state_generation":2}]}`
	rep := inspectServiceStatus(stored, k, keyID, makeOps(pMatch, nil))
	if !rep.LocalAttachmentObserved || !rep.AttachmentVerified {
		t.Fatalf("case 1 (exact match) expected verified, got local=%v verified=%v", rep.LocalAttachmentObserved, rep.AttachmentVerified)
	}

	// 2. Stale generation -> Unverified.
	pStaleGen := `{"publications":[{"route_id":"pub-r20","lease_id":"lease-A","owner_key_id":"` + keyID + `","publication_state":"ACTIVE","desired_enabled":true,"session_live":true,"session_evidence":{"lease_id":"lease-A","session_id":"sess-lease-A-g6","generation":6,"agent_key_id":"` + keyID + `","session_live":true},"lease_state":"ACTIVE","admission":"READY","url":"https://relay.example.test/r/pub-r20/mcp","state_generation":2}]}`
	if rep := inspectServiceStatus(stored, k, keyID, makeOps(pStaleGen, nil)); rep.AttachmentVerified {
		t.Fatal("case 2 (stale generation) must be unverified")
	}

	// 3. Different lease with same key & generation -> Unverified.
	pDiffLease := `{"publications":[{"route_id":"pub-r20","lease_id":"lease-B","owner_key_id":"` + keyID + `","publication_state":"ACTIVE","desired_enabled":true,"session_live":true,"session_evidence":{"lease_id":"lease-B","session_id":"sess-lease-B-g5","generation":5,"agent_key_id":"` + keyID + `","session_live":true},"lease_state":"ACTIVE","admission":"READY","url":"https://relay.example.test/r/pub-r20/mcp","state_generation":2}]}`
	if rep := inspectServiceStatus(stored, k, keyID, makeOps(pDiffLease, nil)); rep.AttachmentVerified {
		t.Fatal("case 3 (different lease, same key & gen) must be unverified")
	}

	// 4. Different session ID with same key, lease & generation -> Unverified.
	pDiffSess := `{"publications":[{"route_id":"pub-r20","lease_id":"lease-A","owner_key_id":"` + keyID + `","publication_state":"ACTIVE","desired_enabled":true,"session_live":true,"session_evidence":{"lease_id":"lease-A","session_id":"sess-other-g5","generation":5,"agent_key_id":"` + keyID + `","session_live":true},"lease_state":"ACTIVE","admission":"READY","url":"https://relay.example.test/r/pub-r20/mcp","state_generation":2}]}`
	if rep := inspectServiceStatus(stored, k, keyID, makeOps(pDiffSess, nil)); rep.AttachmentVerified {
		t.Fatal("case 4 (different session_id) must be unverified")
	}

	// 5. Missing relay session_evidence (older relay) -> LocalAttachmentObserved=true,
	//    AttachmentVerified=false, ordinary transport still connected (OCL-R20-005).
	pNoEv := `{"publications":[{"route_id":"pub-r20","lease_id":"lease-A","owner_key_id":"` + keyID + `","publication_state":"ACTIVE","desired_enabled":true,"session_live":true,"lease_state":"ACTIVE","admission":"READY","url":"https://relay.example.test/r/pub-r20/mcp","state_generation":2}]}`
	repOldRelay := inspectServiceStatus(stored, k, keyID, makeOps(pNoEv, nil))
	if !repOldRelay.LocalAttachmentObserved || repOldRelay.AttachmentVerified || repOldRelay.Layers.Agent != "connected" {
		t.Fatalf("case 5 (older relay missing session_evidence) got local=%v verified=%v agent=%q",
			repOldRelay.LocalAttachmentObserved, repOldRelay.AttachmentVerified, repOldRelay.Layers.Agent)
	}

	// 6. Relay unavailable -> Unverified.
	if rep := inspectServiceStatus(stored, k, keyID, makeOps("", errors.New("relay unreachable"))); rep.AttachmentVerified {
		t.Fatal("case 6 (relay unavailable) must be unverified")
	}

	// 7. No live session -> Unverified.
	pOffline := `{"publications":[{"route_id":"pub-r20","lease_id":"lease-A","owner_key_id":"` + keyID + `","publication_state":"ACTIVE","desired_enabled":true,"session_live":false,"lease_state":"ACTIVE","admission":"READY","url":"https://relay.example.test/r/pub-r20/mcp","state_generation":2}]}`
	if rep := inspectServiceStatus(stored, k, keyID, makeOps(pOffline, nil)); rep.AttachmentVerified {
		t.Fatal("case 7 (no live session) must be unverified")
	}
}

// TestAuditR20_OCL008_ExpectedVsObservedInstalledArtifactComparison verifies
// that verifyExpectedVsObservedInstalledDigests validates installed artifacts
// against the expected managed-file transformation of rendered artifacts and
// rejects tampered installed files.
func TestAuditR20_OCL008_ExpectedVsObservedInstalledArtifactComparison(t *testing.T) {
	dir := t.TempDir()
	deployDir := filepath.Join(dir, "deploy")
	instDir := filepath.Join(dir, "installed")
	if err := os.MkdirAll(deployDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		t.Fatal(err)
	}
	envRendered := []byte("OCLIV_DOMAIN=example.org\nOCLIV_EDGE_MODE=wildcard\n")
	caddyRendered := []byte(setup.ManagedMarker + " (Caddyfile)\nrelay.example.org {}\n")
	unitRendered := []byte(setup.ManagedMarker + " (systemd unit)\n[Unit]\n")
	_ = os.WriteFile(filepath.Join(deployDir, "relay.env"), envRendered, 0o600)
	_ = os.WriteFile(filepath.Join(deployDir, "Caddyfile"), caddyRendered, 0o644)
	_ = os.WriteFile(filepath.Join(deployDir, "ocliv-relay.service"), unitRendered, 0o644)

	dests := map[string]string{
		"Caddyfile":           filepath.Join(instDir, "Caddyfile"),
		"relay.env":           filepath.Join(instDir, "relay.env"),
		"ocliv-relay.service": filepath.Join(instDir, "ocliv-relay.service"),
	}
	// Install using canonical transformation (InstallEnvTo adds ManagedMarker to relay.env).
	_ = os.WriteFile(dests["Caddyfile"], caddyRendered, 0o644)
	_ = os.WriteFile(dests["ocliv-relay.service"], unitRendered, 0o644)
	if err := setup.InstallEnvTo(deployDir, dests["relay.env"]); err != nil {
		t.Fatalf("InstallEnvTo: %v", err)
	}

	digests, err := verifyExpectedVsObservedInstalledDigests(deployDir, dests)
	if err != nil || len(digests) != 3 {
		t.Fatalf("expected matching installed artifacts, got digests=%v err=%v", digests, err)
	}

	// Tamper installed relay.env -> MUST be rejected!
	if err := os.WriteFile(dests["relay.env"], []byte(setup.ManagedMarker+" (relay environment)\nOCLIV_DOMAIN=evil.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyExpectedVsObservedInstalledDigests(deployDir, dests); err == nil {
		t.Fatal("OCL-R20-008 violated: tampered installed relay.env passed expected-vs-observed digest check")
	}
}
