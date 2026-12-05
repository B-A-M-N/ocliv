package cli

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/agent"
	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/identity"
	"github.com/B-A-M-N/ocliv/internal/secfile"
	"github.com/B-A-M-N/ocliv/internal/setup"
)

// TestAuditR18_OCL001_DirectArgvPythonUnixProbeExecution executes the exact
// multiline Python Unix-socket probe program from qualify-candidate-systemd.sh
// using direct argument-vector execution (no shell interpolation) against a
// real Unix socket server, verifying 401/403 status handling without SyntaxError.
func TestAuditR18_OCL001_DirectArgvPythonUnixProbeExecution(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "probe.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	statusToServe := http.StatusUnauthorized
	var mu sync.Mutex
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			st := statusToServe
			mu.Unlock()
			w.WriteHeader(st)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	probeCode := strings.Join([]string{
		"import socket, sys",
		"s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)",
		"s.settimeout(3.0)",
		"try:",
		"    s.connect(sys.argv[1])",
		"except OSError as e:",
		"    sys.stderr.write(f'socket_error: {e}\\n')",
		"    sys.exit(20)",
		"req = f'GET /v1/agent/connect HTTP/1.1\\r\\nHost: relay.{sys.argv[2]}\\r\\nX-Forwarded-Proto: https\\r\\nConnection: close\\r\\n\\r\\n'",
		"s.sendall(req.encode())",
		"data = s.recv(512).decode('utf-8', 'replace')",
		"s.close()",
		"print(data.splitlines()[0] if data else '')",
	}, "\n")

	out, err := exec.Command("python3", "-c", probeCode, sockPath, "sandbox.ocliv.test").CombinedOutput()
	if err != nil || !strings.Contains(string(out), " 401 ") {
		t.Fatalf("authorized-path direct argv probe failed: err=%v out=%q", err, string(out))
	}

	mu.Lock()
	statusToServe = http.StatusForbidden
	mu.Unlock()
	out, err = exec.Command("python3", "-c", probeCode, sockPath, "sandbox.ocliv.test").CombinedOutput()
	if err != nil || !strings.Contains(string(out), " 403 ") {
		t.Fatalf("unauthorized-path direct argv probe failed: err=%v out=%q", err, string(out))
	}
}

// TestAuditR18_OCL007_ConditionalSupplementaryGroupsInRenderedUnit verifies
// that non-Unix init configurations omit SupplementaryGroups=ocliv-edge while
// Unix-edge configurations include it.
func TestAuditR18_OCL007_ConditionalSupplementaryGroupsInRenderedUnit(t *testing.T) {
	nonUnix := buildInitFiles(initConfig{
		domain:  "example.test",
		mcpHost: "relay.example.test",
		edge:    "single-host",
	})
	if strings.Contains(nonUnix["ocliv-relay.service"], "SupplementaryGroups=ocliv-edge") {
		t.Fatalf("non-Unix systemd unit must NOT require SupplementaryGroups=ocliv-edge:\n%s", nonUnix["ocliv-relay.service"])
	}

	unixEdge := buildInitFiles(initConfig{
		domain:     "example.test",
		mcpHost:    "relay.example.test",
		edge:       "single-host",
		edgeSocket: "/run/ocliv/edge.sock",
	})
	if !strings.Contains(unixEdge["ocliv-relay.service"], "SupplementaryGroups=ocliv-edge") {
		t.Fatalf("Unix-edge systemd unit MUST declare SupplementaryGroups=ocliv-edge:\n%s", unixEdge["ocliv-relay.service"])
	}
}

// TestAuditR18_OCL008_KeyRotationRequiresConfirmedAttachmentNotOwnerFallback
// executes the 7-step R18-008 behavioral regression: publication OwnerKeyID
// matching the new key with an active session MUST NOT settle key_rotate when
// confirmed current runtime attachment evidence is absent; once confirmed
// attachment evidence for the new key is recorded, the operation settles.
func TestAuditR18_OCL008_KeyRotationRequiresConfirmedAttachmentNotOwnerFallback(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("OCLIV_PROFILE", "default")

	store, err := openServices()
	if err != nil {
		t.Fatal(err)
	}
	const svcName = "r18-rot-svc"
	const newKey = "key-r18-rotated-new"
	rec := config.ServiceRecord{
		Name:             svcName,
		Type:             "mcp",
		LocalURL:         "http://127.0.0.1:3000/mcp",
		RelayURL:         "https://relay.example.test",
		Profile:          "default",
		DesiredState:     config.DesiredEnabled,
		ConfigGeneration: 2,
		Revision:         3,
		PublicationID:    "pub-r18-1",
		PublicURL:        "https://relay.example.test/r/pub-r18-1/mcp",
		Identity: &config.HostedServiceIdentity{
			ServiceID:  "svc-r18-1",
			OwnerKeyID: newKey,
		},
		Reconcile: &config.ReconcileStatus{
			OperationID:   "op-rot-r18",
			OperationKind: "key_rotate",
			Phase:         config.RebindPhaseAwaitingProof,
			IntendedKeyID: newKey,
		},
	}
	if err := store.Put(rec); err != nil {
		t.Fatal(err)
	}
	stored, ok, err := store.Get(svcName)
	if err != nil || !ok {
		t.Fatalf("store.Get: ok=%v err=%v", ok, err)
	}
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
	writeEv := func(authKey, sessID, confirmedAt string) {
		t.Helper()
		raw, _ := json.MarshalIndent(RuntimeConfigEvidence{
			SchemaVersion:             currentEvidenceSchemaVersion,
			ServiceID:                 "svc-r18-1",
			ServiceName:               svcName,
			Profile:                   "default",
			Role:                      runtimeRolePublisher,
			PublicationID:             "pub-r18-1",
			ConfigGeneration:          2,
			ConfigDigest:              digest,
			PID:                       os.Getpid(),
			ProcessStartID:            startID,
			LoadedKeyID:               newKey,
			AuthenticatedSessionKeyID: authKey,
			SessionID:                 sessID,
			SessionGeneration:         5,
			AttachmentConfirmedAt:     confirmedAt,
			RuntimeInstance:           "inst-r18-1",
			ObservedAt:                time.Now().UTC().Format(time.RFC3339Nano),
		}, "", "  ")
		if err := secfile.WriteAtomic(evPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	k, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pubPayload := `{"publications":[{"route_id":"pub-r18-1","lease_id":"lease-r18","owner_key_id":"` + newKey + `","publication_state":"ACTIVE","desired_enabled":true,"session_live":true,"session_evidence":{"lease_id":"lease-r18","session_id":"sess-lease-r18-g5","generation":5,"agent_key_id":"` + newKey + `","session_live":true},"lease_state":"ACTIVE","admission":"READY","url":"https://relay.example.test/r/pub-r18-1/mcp","state_generation":2}]}`
	ops := serviceOps{
		mgmtCall: func(string, *identity.KeyPair, string, string, string) (int, []byte, error) {
			return http.StatusOK, []byte(pubPayload), nil
		},
		probeLoc: func(string, time.Duration) error { return nil },
		probePub: func(string, time.Duration) (int, error) { return http.StatusUnauthorized, nil },
	}

	// Step 1-5: Publication OwnerKeyID is newKey and session is live, but
	// confirmed runtime attachment evidence is withheld. Rotation MUST remain unverified.
	writeEv("", "", "")
	repNoAttach := inspectServiceStatus(stored, k, newKey, ops)
	if repNoAttach.PublicationOwnerKeyID != newKey {
		t.Fatalf("expected PublicationOwnerKeyID=%q, got %q", newKey, repNoAttach.PublicationOwnerKeyID)
	}
	if repNoAttach.ObservedKeyID != "" || repNoAttach.AuthenticatedKeyID != "" || repNoAttach.AttachmentVerified {
		t.Fatalf("OCL-R18-008 violated: OwnerKeyID fallback populated observed/authenticated key: %+v", repNoAttach)
	}
	outPending, err := settleServiceReadinessForOpCAS(store, svcName, stored.Revision, "op-rot-r18", 2, repNoAttach, 1, stored.PublicURL, time.Now().UTC())
	if err != nil {
		t.Fatalf("settle without attachment: %v", err)
	}
	if outPending.Record.Reconcile == nil || outPending.Record.Reconcile.Phase == config.RebindPhaseVerified {
		t.Fatalf("OCL-R18-008 violated: key_rotate settled without confirmed attachment evidence: %+v", outPending.Record.Reconcile)
	}

	// Step 6-7: Record confirmed runtime attachment for newKey; rotation MUST settle.
	writeEv(newKey, "sess-lease-r18-g5", time.Now().UTC().Format(time.RFC3339Nano))
	repAttached := inspectServiceStatus(outPending.Record, k, newKey, ops)
	if !repAttached.AttachmentVerified || repAttached.AuthenticatedKeyID != newKey || repAttached.AttachedSessionID != "sess-lease-r18-g5" {
		t.Fatalf("expected verified attachment evidence on status report, got: %+v", repAttached)
	}
	outSettled, err := settleServiceReadinessForOpCAS(store, svcName, outPending.Record.Revision, "op-rot-r18", 2, repAttached, 1, stored.PublicURL, time.Now().UTC())
	if err != nil {
		t.Fatalf("settle with attachment: %v", err)
	}
	if outSettled.Record.Reconcile == nil || outSettled.Record.Reconcile.Phase != config.RebindPhaseVerified {
		t.Fatalf("expected VERIFIED after confirmed attachment, got: %+v", outSettled.Record.Reconcile)
	}
}

// TestAuditR18_OCL009_RunnerEmitsClosedOnTerminalExit verifies that Runner.Run
// emits CLOSED on context cancellation so attachment invalidation is guaranteed.
func TestAuditR18_OCL009_RunnerEmitsClosedOnTerminalExit(t *testing.T) {
	k, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var states []string
	rn := &agent.Runner{
		Cfg:   config.Agent{RelayURL: "http://127.0.0.1:1"},
		Key:   k,
		KeyID: "key-test-close",
		OnState: func(st string) {
			states = append(states, st)
		},
	}
	_ = rn.Run(ctx)
	foundClosed := false
	for _, s := range states {
		if s == "CLOSED" {
			foundClosed = true
			break
		}
	}
	if !foundClosed {
		t.Fatalf("expected Runner.Run to emit CLOSED on terminal exit, got states=%v", states)
	}
}

// TestAuditR18_OCL010_RevalidateStageVerifiesArtifactDigestsAndEdgeStage
// verifies that revalidateStage rejects tampered rendered artifacts whose
// SHA-256 no longer matches ArtifactDigests and recognizes StageEdgeReady.
func TestAuditR18_OCL010_RevalidateStageVerifiesArtifactDigestsAndEdgeStage(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"Caddyfile", "relay.env", "ocliv-relay.service"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("initial-"+f+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	digests, err := computeRenderedArtifactDigests(dir)
	if err != nil {
		t.Fatalf("computeRenderedArtifactDigests: %v", err)
	}
	st := setupState{
		OutDir:          dir,
		ArtifactDigests: digests,
		StageEvidence: map[string]string{
			stageArtifactsRendered: dir,
		},
	}
	check := revalidateStage(st)
	if !check(stageArtifactsRendered) {
		t.Fatal("expected unmodified rendered artifacts to revalidate")
	}
	// Mutate Caddyfile on disk: digest check MUST fail revalidation.
	if err := os.WriteFile(filepath.Join(dir, "Caddyfile"), []byte("tampered-caddyfile\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if check(stageArtifactsRendered) {
		t.Fatal("expected tampered Caddyfile to fail ARTIFACTS_RENDERED revalidation")
	}
	if setup.StageIndex(setup.StageEdgeReady) <= setup.StageIndex(setup.StageRelayReady) ||
		setup.StageIndex(setup.StageEdgeReady) >= setup.StageIndex(setup.StageComplete) {
		t.Fatalf("expected StageEdgeReady between StageRelayReady and StageComplete, order=%v", setup.StageOrder)
	}
}
