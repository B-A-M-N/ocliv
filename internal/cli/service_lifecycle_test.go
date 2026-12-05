package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/identity"
	"github.com/B-A-M-N/ocliv/internal/setup"
)

const testSystemdInvocationID = "a1b2c3d4e5f60718293a4b5c6d7e8f90"

func mockSystemdShow(args []string, invID string) string {
	if len(args) >= 3 && args[2] == "LoadState" {
		return "loaded"
	}
	if len(args) >= 3 && args[2] == "MainPID" {
		if invID == "" {
			invID = testSystemdInvocationID
		}
		return fmt.Sprintf("MainPID=%d\nInvocationID=%s\nJob=0\n", os.Getpid(), invID)
	}
	return "loaded"
}

func TestAuditR3002_SettleServiceReadinessCASRequiresRevisionAndExactGeneration(t *testing.T) {
	store := config.OpenServiceStore(t.TempDir())
	rec, err := store.CreateAtomic(config.ServiceRecord{
		Name:                    "tools",
		Type:                    "mcp",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        5,
		AppliedConfigGeneration: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	rep := ServiceStatusReport{Name: "tools", State: ServiceStateServing, PublicURL: "https://relay.example.test/r/abc/mcp"}

	// Revision 0 must be rejected.
	if _, err := settleServiceReadinessCAS(store, "tools", 0, 5, rep, 0, "", time.Now()); err == nil {
		t.Fatal("expected revision 0 to be rejected")
	}

	// Simulate concurrent generation bump from 5 -> 6 before generation 5 settles.
	bumped, err := store.UpdateCAS("tools", rec.Revision, func(r *config.ServiceRecord) error {
		r.ConfigGeneration = 6
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Settling with stale revision must fail CAS.
	if _, err := settleServiceReadinessCAS(store, "tools", rec.Revision, 5, rep, 0, "", time.Now()); err == nil {
		t.Fatal("expected stale revision CAS to fail")
	}

	// Settling targetGen=5 against current ConfigGeneration=6 must NOT credit AppliedConfigGeneration=6.
	settled, err := settleServiceReadinessCAS(store, "tools", bumped.Revision, 5, rep, 0, "", time.Now())
	if err != nil {
		t.Fatalf("settle failed: %v", err)
	}
	if settled.Record.AppliedConfigGeneration != 4 || settled.ConfigurationApplied || !settled.PendingVerification || !settled.Superseded {
		t.Fatalf("unexpected settlement outcome for superseded gen 5: %+v", settled)
	}

	// OCL-R4-001: A healthy publisher reporting ObservedConfigGeneration=5 must NOT
	// settle targetGen=6 even when ConfigGeneration==6.
	staleRuntimeRep := rep
	staleRuntimeRep.ObservedConfigGeneration = 5
	notSettled, err := settleServiceReadinessCAS(store, "tools", settled.Record.Revision, 6, staleRuntimeRep, 0, "", time.Now())
	if err != nil {
		t.Fatalf("settle with stale runtime gen failed: %v", err)
	}
	if notSettled.Record.AppliedConfigGeneration != 4 || notSettled.ConfigurationApplied || !notSettled.PendingVerification {
		t.Fatalf("unexpected settlement outcome for stale gen 5: %+v", notSettled)
	}

	// Settling exact targetGen=6 with ObservedConfigGeneration=6 advances AppliedConfigGeneration=6.
	freshRuntimeRep := rep
	freshRuntimeRep.ObservedConfigGeneration = 6
	settled2, err := settleServiceReadinessCAS(store, "tools", notSettled.Record.Revision, 6, freshRuntimeRep, 0, "", time.Now())
	if err != nil {
		t.Fatalf("exact generation settle failed: %v", err)
	}
	if settled2.Record.AppliedConfigGeneration != 6 || !settled2.ConfigurationApplied || settled2.PendingVerification {
		t.Fatalf("unexpected settlement outcome for exact gen 6: %+v", settled2)
	}
}

func TestAuditR5001_RuntimeConfigEvidenceAndPendingStatePreservation(t *testing.T) {
	t.Setenv("OCLIV_CONFIG_DIR", t.TempDir())
	profile := "default"
	store := config.OpenServiceStore(t.TempDir())
	nextRetry := time.Now().UTC().Add(2 * time.Minute).Format(time.RFC3339)
	rec, err := store.CreateAtomic(config.ServiceRecord{
		Name:                    "tools",
		Type:                    "mcp",
		LocalURL:                "http://127.0.0.1:8080/mcp",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        6,
		AppliedConfigGeneration: 5,
		Identity:                &config.HostedServiceIdentity{ServiceID: "svc-r5-1", Name: "tools"},
		Reconcile: &config.ReconcileStatus{
			OperationID:             "op-keep-1",
			Phase:                   config.RebindPhaseAwaitingProof,
			Attempt:                 2,
			PendingRebindGeneration: 6,
			NextRetryAt:             nextRetry,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := computeServiceConfigDigest(rec)

	// Case 1: Missing runtime evidence must NOT advance AppliedConfigGeneration
	// and MUST preserve OperationID, Attempt, PendingRebindGeneration, and NextRetryAt.
	repMissing := ServiceStatusReport{
		Name:       "tools",
		State:      ServiceStateServing,
		RunningNow: true,
		PublicURL:  "https://relay.example.test/r/abc/mcp",
	}
	afterMissing, err := settleServiceReadinessForOpCAS(store, "tools", rec.Revision, "op-keep-1", 6, repMissing, 0, "", time.Now())
	if err != nil {
		t.Fatalf("settle with missing runtime evidence failed: %v", err)
	}
	if afterMissing.Record.AppliedConfigGeneration != 5 || afterMissing.ConfigurationApplied || !afterMissing.PendingVerification {
		t.Fatalf("expected unverified pending settlement, got %+v", afterMissing)
	}
	rc := afterMissing.Record.Reconcile
	if rc == nil || rc.Phase != config.RebindPhaseAwaitingProof || rc.OperationID != "op-keep-1" ||
		rc.PendingRebindGeneration != 6 || rc.Attempt != 2 || rc.NextRetryAt != nextRetry {
		t.Fatalf("expected Phase=AWAITING_PROOF and preserved op/attempt/nextRetry, got %+v", rc)
	}

	// Case 2: Production writer emits gen 5; consumer reads gen 5 -> still refused for targetGen 6.
	recGen5 := rec
	recGen5.ConfigGeneration = 5
	inst5, err := writeRuntimeConfigEvidence(profile, recGen5, runtimeRolePublisher)
	if err != nil {
		t.Fatalf("writeRuntimeConfigEvidence(gen 5): %v", err)
	}
	defer removeRuntimeConfigEvidence(profile, "tools", runtimeRolePublisher, inst5)
	ev5, ok := readRuntimeConfigEvidence(profile, "tools", runtimeRolePublisher, "svc-r5-1", digest, 0, "")
	if !ok || ev5.ConfigGeneration != 5 {
		t.Fatalf("readRuntimeConfigEvidence got (%+v, %v), want gen 5", ev5, ok)
	}
	repGen5 := repMissing
	repGen5.ObservedConfigGeneration = ev5.ConfigGeneration
	afterGen5, err := settleServiceReadinessForOpCAS(store, "tools", afterMissing.Record.Revision, "op-keep-1", 6, repGen5, 0, "", time.Now())
	if err != nil {
		t.Fatalf("settle with stale gen 5 evidence failed: %v", err)
	}
	if afterGen5.Record.AppliedConfigGeneration != 5 || afterGen5.Record.Reconcile.Phase != config.RebindPhaseAwaitingProof {
		t.Fatalf("expected pending gen 5 refusal, got %+v", afterGen5.Record)
	}

	// Case 3: Publisher reloads gen 6 and writes runtime evidence -> consumer reads gen 6 -> settles cleanly.
	inst6, err := writeRuntimeConfigEvidence(profile, rec, runtimeRolePublisher)
	if err != nil {
		t.Fatalf("writeRuntimeConfigEvidence(gen 6): %v", err)
	}
	defer removeRuntimeConfigEvidence(profile, "tools", runtimeRolePublisher, inst6)
	ev6, ok := readRuntimeConfigEvidence(profile, "tools", runtimeRolePublisher, "svc-r5-1", digest, 0, "")
	if !ok || ev6.ConfigGeneration != 6 {
		t.Fatalf("readRuntimeConfigEvidence got (%+v, %v), want gen 6", ev6, ok)
	}
	repGen6 := repMissing
	repGen6.ObservedConfigGeneration = ev6.ConfigGeneration
	afterGen6, err := settleServiceReadinessForOpCAS(store, "tools", afterGen5.Record.Revision, "op-keep-1", 6, repGen6, 0, "", time.Now())
	if err != nil {
		t.Fatalf("settle with matching gen 6 evidence failed: %v", err)
	}
	if afterGen6.Record.AppliedConfigGeneration != 6 || !afterGen6.ConfigurationApplied || afterGen6.Record.Reconcile.Phase != config.RebindPhaseVerified {
		t.Fatalf("expected VERIFIED settlement after gen 6, got %+v", afterGen6)
	}
}

func TestAuditR6001_R6002_RuntimeEvidenceRejectsPIDReuseEmptyServiceIDDigestMismatchAndOlderCleanup(t *testing.T) {
	t.Setenv("OCLIV_CONFIG_DIR", t.TempDir())
	profile := "default"
	rec := config.ServiceRecord{
		Name:             "api",
		Type:             "http",
		LocalURL:         "http://127.0.0.1:4000",
		ConfigGeneration: 3,
		Identity:         &config.HostedServiceIdentity{ServiceID: "svc-immutable-1", Name: "api"},
	}
	digest := computeServiceConfigDigest(rec)

	// Publisher A writes evidence, then Publisher B replaces it.
	instA, err := writeRuntimeConfigEvidence(profile, rec, runtimeRolePublisher)
	if err != nil {
		t.Fatalf("write A: %v", err)
	}
	instB, err := writeRuntimeConfigEvidence(profile, rec, runtimeRolePublisher)
	if err != nil {
		t.Fatalf("write B: %v", err)
	}
	if instA == instB {
		t.Fatal("expected distinct RuntimeInstance IDs")
	}

	// OCL-R6-002: Older Publisher A cleanup must NOT remove Publisher B's evidence.
	removeRuntimeConfigEvidence(profile, "api", runtimeRolePublisher, instA)
	if ev, ok := readRuntimeConfigEvidence(profile, "api", runtimeRolePublisher, "svc-immutable-1", digest, os.Getpid(), ""); !ok || ev.RuntimeInstance != instB {
		t.Fatalf("older publisher cleanup deleted or corrupted newer evidence: ok=%v ev=%+v", ok, ev)
	}

	// OCL-R6-001: Mismatched ConfigDigest must fail closed.
	if _, ok := readRuntimeConfigEvidence(profile, "api", runtimeRolePublisher, "svc-immutable-1", "deadbeef", os.Getpid(), ""); ok {
		t.Fatal("expected mismatched ConfigDigest to fail closed")
	}

	// OCL-R6-001: Mismatched MainPID or InvocationID must fail closed.
	if _, ok := readRuntimeConfigEvidence(profile, "api", runtimeRolePublisher, "svc-immutable-1", digest, os.Getpid()+99999, ""); ok {
		t.Fatal("expected mismatched MainPID to fail closed")
	}
	if _, ok := readRuntimeConfigEvidence(profile, "api", runtimeRolePublisher, "svc-immutable-1", digest, os.Getpid(), "inv-other"); ok {
		t.Fatal("expected mismatched InvocationID to fail closed")
	}

	// OCL-R6-001: Corrupt ProcessStartID (simulating PID reuse) must fail closed.
	p, _ := runtimeEvidencePath(profile, "api", runtimeRolePublisher)
	ev, ok := readRuntimeEvidenceFileRaw(p)
	if !ok {
		t.Fatal("expected raw evidence file readable")
	}
	evReused := ev
	evReused.ProcessStartID = "999999999999"
	rawReused, _ := json.Marshal(evReused)
	if err := os.WriteFile(p, rawReused, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := readRuntimeConfigEvidence(profile, "api", runtimeRolePublisher, "svc-immutable-1", digest, os.Getpid(), ""); ok {
		t.Fatal("expected PID-reused ProcessStartID mismatch to fail closed")
	}

	// OCL-R6-001: Empty ev.ServiceID when expectedServiceID is non-empty must fail closed.
	evEmptyID := ev
	evEmptyID.ServiceID = ""
	rawEmptyID, _ := json.Marshal(evEmptyID)
	if err := os.WriteFile(p, rawEmptyID, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := readRuntimeConfigEvidence(profile, "api", runtimeRolePublisher, "svc-immutable-1", digest, os.Getpid(), ""); ok {
		t.Fatal("expected empty ServiceID in evidence to fail closed when expectedServiceID is set")
	}
}

func TestAuditR6004_DelayedEvidenceAcrossConsecutiveReconcilePassesDoesNotLoopRestarts(t *testing.T) {
	seedEnrolledProfileForTest(t, "https://relay.example")
	k, keyID, err := loadKeyForProfile("default")
	if err != nil {
		t.Fatal(err)
	}
	store, err := openServices()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := store.CreateAtomic(config.ServiceRecord{
		Name:                    "delayed-svc",
		Type:                    "http",
		LocalURL:                "http://127.0.0.1:4100",
		Auth:                    "protected",
		Profile:                 "default",
		RelayURL:                "https://relay.example",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        2,
		AppliedConfigGeneration: 1,
		LeaseID:                 "lse-delay-1",
		PublicURL:               "https://delayed.t.relay.example",
		SystemdUnit:             "ocliv-publisher@delayed-svc.service",
		Identity:                &config.HostedServiceIdentity{ServiceID: "svc-delay-1", Name: "delayed-svc", OwnerKeyID: keyID, RelayID: "https://relay.example"},
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("INVOCATION_ID", testSystemdInvocationID)
	restartCount := 0
	ops := serviceOps{
		probeLoc:  func(string, time.Duration) error { return nil },
		probeEdge: func(string, time.Duration) (int, error) { return http.StatusOK, nil },
		systemctl: func(args ...string) (string, error) {
			if len(args) > 0 && args[0] == "restart" {
				restartCount++
				return "", nil
			}
			if len(args) > 0 && args[0] == "is-active" {
				return "active", nil
			}
			if len(args) > 0 && args[0] == "is-enabled" {
				return "enabled", nil
			}
			if len(args) > 0 && args[0] == "show" {
				return mockSystemdShow(args, testSystemdInvocationID), nil
			}
			return "", nil
		},
		mgmtCall: func(_ string, _ *identity.KeyPair, _, method, path string) (int, []byte, error) {
			if method == http.MethodGet && path == "/v1/agent/lease/lse-delay-1/status" {
				return http.StatusOK, []byte(`{"lease_id":"lse-delay-1","port":4100,"access_mode":"protected","status":"ACTIVE","generation":2,"url":"https://delayed.t.relay.example","route_live":true,"route_available":true}`), nil
			}
			return http.StatusNotFound, nil, nil
		},
	}

	now := time.Now().UTC()
	// Pass 1: issues exactly ONE restart and enters RebindPhaseAwaitingProof.
	if _, err := reconcileServiceOnce(store, rec.Name, k, keyID, ops, now); err != nil {
		t.Fatalf("pass 1: %v", err)
	}
	if restartCount != 1 {
		t.Fatalf("pass 1 restartCount=%d, want 1", restartCount)
	}
	// Pass 2 & Pass 3 (within ProofDeadline) while runtime evidence is still delayed:
	// MUST NOT issue additional restarts while transport is SERVING in AWAITING_PROOF.
	if _, err := reconcileServiceOnce(store, rec.Name, k, keyID, ops, now.Add(1*time.Minute)); err != nil {
		t.Fatalf("pass 2: %v", err)
	}
	if _, err := reconcileServiceOnce(store, rec.Name, k, keyID, ops, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("pass 3: %v", err)
	}
	if restartCount != 1 {
		t.Fatalf("delayed runtime evidence caused repeated restarts: restartCount=%d, want 1", restartCount)
	}
	mid, _, _ := store.Get(rec.Name)
	if mid.AppliedConfigGeneration != 1 || mid.Reconcile == nil || mid.Reconcile.Phase != config.RebindPhaseAwaitingProof {
		t.Fatalf("expected Applied=1 and Phase=AWAITING_PROOF while delayed, got %+v", mid)
	}
	// Pass 3b (AFTER ProofDeadline expires): MUST classify PROOF_DEADLINE_EXPIRED
	// and STILL NOT blindly loop restarts!
	if _, err := reconcileServiceOnce(store, rec.Name, k, keyID, ops, now.Add(10*time.Minute)); err != nil {
		t.Fatalf("pass 3b: %v", err)
	}
	if _, err := reconcileServiceOnce(store, rec.Name, k, keyID, ops, now.Add(20*time.Minute)); err != nil {
		t.Fatalf("pass 3c: %v", err)
	}
	if restartCount != 1 {
		t.Fatalf("expired proof deadline caused repeated restarts: restartCount=%d, want 1", restartCount)
	}

	// Pass 4: runtime evidence finally arrives for gen 2 -> settles VERIFIED without restarting!
	inst, err := writeRuntimeConfigEvidence("default", mid, runtimeRolePublisher)
	if err != nil {
		t.Fatal(err)
	}
	defer removeRuntimeConfigEvidence("default", rec.Name, runtimeRolePublisher, inst)
	if _, err := reconcileServiceOnce(store, rec.Name, k, keyID, ops, now.Add(21*time.Minute)); err != nil {
		t.Fatalf("pass 4: %v", err)
	}
	if restartCount != 1 {
		t.Fatalf("pass 4 unexpectedly restarted: restartCount=%d, want 1", restartCount)
	}
	final, _, _ := store.Get(rec.Name)
	if final.AppliedConfigGeneration != 2 || final.Reconcile == nil || final.Reconcile.Phase != config.RebindPhaseVerified {
		t.Fatalf("expected Applied=2 and Phase=VERIFIED after evidence arrived, got %+v", final)
	}
}

func TestAuditR3UX001_InteractiveSetupRecommendsTopologyByIntent(t *testing.T) {
	var out bytes.Buffer
	h, e, ok := promptInteractiveSetup(strings.NewReader("1\nrelay.example.net\n"), &out, setup.Detection{Path: setup.PathDirectV4}, setupState{}, false, DefaultEdgeMode())
	if !ok || h != "relay.example.net" || e != "single-host" {
		t.Fatalf("MCP-only selection got (%q, %q, %v), want (relay.example.net, single-host, true)", h, e, ok)
	}

	out.Reset()
	h2, e2, ok2 := promptInteractiveSetup(strings.NewReader("3\napps.example.net\n"), &out, setup.Detection{Path: setup.PathDirectV4}, setupState{}, false, DefaultEdgeMode())
	if !ok2 || h2 != "apps.example.net" || e2 != "wildcard" {
		t.Fatalf("Both selection got (%q, %q, %v), want (apps.example.net, wildcard, true)", h2, e2, ok2)
	}
}

// TestHelperProcessConcurrentRebind is invoked as two independent OS child
// processes by TestAuditR7003_TwoIndependentOSProcessesRebindExactlyOnce.
func TestHelperProcessConcurrentRebind(t *testing.T) {
	if os.Getenv("OCLIV_TEST_CONCURRENT_REBIND") != "1" {
		return
	}
	cfgDir := os.Getenv("OCLIV_CONFIG_DIR")
	counterFile := os.Getenv("OCLIV_REBIND_COUNTER_FILE")
	goFile := os.Getenv("OCLIV_REBIND_GO_FILE")
	store := config.OpenServiceStore(cfgDir)

	// Wait for parent barrier so both independent OS processes race simultaneously.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(goFile); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	ops := serviceOps{
		systemctl: func(args ...string) (string, error) {
			if len(args) > 0 && args[0] == "restart" {
				// Append one byte per restart invocation; sleep slightly so both
				// processes genuinely contend on the cross-process flock.
				f, err := os.OpenFile(counterFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
				if err == nil {
					_, _ = f.WriteString("R")
					_ = f.Close()
				}
				time.Sleep(150 * time.Millisecond)
				return "", nil
			}
			return "", nil
		},
	}
	rep := ServiceStatusReport{Name: "race-svc", State: ServiceStateServing, PublicURL: "https://race.example.test"}
	if _, err := executeCoordinatedRebind(store, "race-svc", rep, 1, "https://race.example.test", ops, time.Now().UTC()); err != nil {
		t.Fatalf("executeCoordinatedRebind: %v", err)
	}
}

// TestAuditR7003_TwoIndependentOSProcessesRebindExactlyOnce launches two
// independent OS processes against the same ServiceStore and proves the
// cross-process coordinator executes exactly ONE restart (OCL-R7-001..003).
func TestAuditR7003_TwoIndependentOSProcessesRebindExactlyOnce(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OCLIV_CONFIG_DIR", cfgDir)
	store := config.OpenServiceStore(cfgDir)
	if _, err := store.CreateAtomic(config.ServiceRecord{
		Name:                    "race-svc",
		Type:                    "http",
		LocalURL:                "http://127.0.0.1:4200",
		Profile:                 "default",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        2,
		AppliedConfigGeneration: 1,
		SystemdUnit:             "ocliv-publisher@race-svc.service",
	}); err != nil {
		t.Fatal(err)
	}

	counterFile := filepath.Join(dir, "restarts.log")
	goFile := filepath.Join(dir, "go.signal")

	spawn := func() *exec.Cmd {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcessConcurrentRebind$")
		cmd.Env = append(os.Environ(),
			"OCLIV_TEST_CONCURRENT_REBIND=1",
			"OCLIV_CONFIG_DIR="+cfgDir,
			"OCLIV_REBIND_COUNTER_FILE="+counterFile,
			"OCLIV_REBIND_GO_FILE="+goFile,
		)
		return cmd
	}
	p1 := spawn()
	p2 := spawn()
	var out1, out2 bytes.Buffer
	p1.Stdout, p1.Stderr = &out1, &out1
	p2.Stdout, p2.Stderr = &out2, &out2
	if err := p1.Start(); err != nil {
		t.Fatalf("start p1: %v", err)
	}
	if err := p2.Start(); err != nil {
		t.Fatalf("start p2: %v", err)
	}
	// Release both independent OS processes simultaneously.
	if err := os.WriteFile(goFile, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	err1 := p1.Wait()
	err2 := p2.Wait()
	if err1 != nil || err2 != nil {
		t.Fatalf("child processes failed: err1=%v (%s), err2=%v (%s)", err1, out1.String(), err2, out2.String())
	}

	raw, err := os.ReadFile(counterFile)
	if err != nil {
		t.Fatalf("read restart counter: %v", err)
	}
	if len(raw) != 1 {
		t.Fatalf("expected exactly 1 restart across two competing OS processes, got %d (%q)", len(raw), string(raw))
	}
	rec, ok, err := store.Get("race-svc")
	if err != nil || !ok {
		t.Fatalf("reload race-svc: ok=%v err=%v", ok, err)
	}
	if rec.Reconcile == nil || rec.Reconcile.Phase != config.RebindPhaseAwaitingProof || rec.Reconcile.OperationID == "" {
		t.Fatalf("expected Phase=AWAITING_PROOF with OperationID persisted, got %+v", rec.Reconcile)
	}
}

func TestAuditR8001_InterruptedApplyingRecoversWithoutStranding(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("OCLIV_CONFIG_DIR", cfgDir)
	store := config.OpenServiceStore(cfgDir)

	// Case A: Crash after APPLYING before restart ran — complete pre-execution
	// snapshot matches live unit identity (affirmative nonexecution proof, OCL-R10-003).
	t.Setenv("INVOCATION_ID", testSystemdInvocationID)
	recA, err := store.CreateAtomic(config.ServiceRecord{
		Name:                    "crash-before",
		Type:                    "http",
		LocalURL:                "http://127.0.0.1:4300",
		Profile:                 "default",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        2,
		AppliedConfigGeneration: 1,
		SystemdUnit:             "ocliv-publisher@crash-before.service",
		Identity:                &config.HostedServiceIdentity{ServiceID: "svc-crash-a", Name: "crash-before"},
		Reconcile: &config.ReconcileStatus{
			OperationID:                   "op-crashed-a",
			OperationKind:                 "rebind",
			Phase:                         config.RebindPhaseApplying,
			PublisherStep:                 config.StepPending,
			PendingRebindGeneration:       2,
			PreviousPublisherPID:          os.Getpid(),
			PreviousPublisherInvocationID: testSystemdInvocationID,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	restartsA := 0
	opsA := serviceOps{
		systemctl: func(args ...string) (string, error) {
			if len(args) > 0 && args[0] == "restart" {
				restartsA++
			}
			if len(args) > 0 && args[0] == "is-active" {
				return "active", nil
			}
			if len(args) > 0 && args[0] == "show" {
				return mockSystemdShow(args, testSystemdInvocationID), nil
			}
			return "", nil
		},
	}
	if _, err := executeCoordinatedRebind(store, recA.Name, ServiceStatusReport{Name: recA.Name, State: ServiceStateServing}, 1, "", opsA, time.Now().UTC()); err != nil {
		t.Fatalf("recover crash-before: %v", err)
	}
	if restartsA != 1 {
		t.Fatalf("expected 1 recovery restart when runtime had not applied gen 2, got %d", restartsA)
	}
	afterA, _, _ := store.Get(recA.Name)
	if afterA.Reconcile == nil || afterA.Reconcile.Phase != config.RebindPhaseAwaitingProof || afterA.Reconcile.OperationID != "op-crashed-a" {
		t.Fatalf("expected AWAITING_PROOF preserving op-crashed-a, got %+v", afterA.Reconcile)
	}

	// Case B: Crash after APPLYING AND after restart already loaded gen 2 -> recover with 0 restarts!
	recB, err := store.CreateAtomic(config.ServiceRecord{
		Name:                    "crash-after",
		Type:                    "http",
		LocalURL:                "http://127.0.0.1:4301",
		Profile:                 "default",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        2,
		AppliedConfigGeneration: 1,
		SystemdUnit:             "ocliv-publisher@crash-after.service",
		Identity:                &config.HostedServiceIdentity{ServiceID: "svc-crash-b", Name: "crash-after"},
		Reconcile: &config.ReconcileStatus{
			OperationID:             "op-crashed-b",
			Phase:                   config.RebindPhaseApplying,
			PendingRebindGeneration: 2,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	instB, err := writeRuntimeConfigEvidence("default", recB, runtimeRolePublisher)
	if err != nil {
		t.Fatal(err)
	}
	defer removeRuntimeConfigEvidence("default", recB.Name, runtimeRolePublisher, instB)

	restartsB := 0
	opsB := serviceOps{
		systemctl: func(args ...string) (string, error) {
			if len(args) > 0 && args[0] == "restart" {
				restartsB++
			}
			if len(args) > 0 && args[0] == "is-active" {
				return "active", nil
			}
			if len(args) > 0 && args[0] == "show" {
				return mockSystemdShow(args, testSystemdInvocationID), nil
			}
			return "", nil
		},
	}
	if _, err := executeCoordinatedRebind(store, recB.Name, ServiceStatusReport{Name: recB.Name, State: ServiceStateServing}, 1, "", opsB, time.Now().UTC()); err != nil {
		t.Fatalf("recover crash-after: %v", err)
	}
	if restartsB != 0 {
		t.Fatalf("expected 0 restarts when crashed APPLYING runtime already loaded gen 2, got %d", restartsB)
	}
	afterB, _, _ := store.Get(recB.Name)
	if afterB.Reconcile == nil || afterB.Reconcile.Phase != config.RebindPhaseAwaitingProof || afterB.Reconcile.OperationID != "op-crashed-b" {
		t.Fatalf("expected AWAITING_PROOF preserving op-crashed-b, got %+v", afterB.Reconcile)
	}
}

func TestAuditR8002_R8004_R8006_StopLockFailureStaleRemovalAndStaleOpSettlement(t *testing.T) {
	seedEnrolledProfileForTest(t, "https://relay.example")
	k, keyID, err := loadKeyForProfile("default")
	if err != nil {
		t.Fatal(err)
	}
	store, err := openServices()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := store.CreateAtomic(config.ServiceRecord{
		Name:         "lock-stop-svc",
		Type:         "http",
		LocalURL:     "http://127.0.0.1:4400",
		Profile:      "default",
		RelayURL:     "https://relay.example",
		DesiredState: config.DesiredConfigured,
		SystemdUnit:  "ocliv-publisher@lock-stop-svc.service",
		Identity:     &config.HostedServiceIdentity{SchemaVersion: config.CurrentIdentitySchemaVersion, ServiceID: "svc-lock-1", Name: "lock-stop-svc", OwnerKeyID: keyID, RelayID: "https://relay.example"},
		Reconcile:    &config.ReconcileStatus{OperationID: "op-current-1"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// OCL-R8-006: Stale OperationID must be rejected by settleServiceReadinessForOpCAS.
	if _, err := settleServiceReadinessForOpCAS(store, rec.Name, rec.Revision, "op-stale-999", 1, ServiceStatusReport{Name: rec.Name, State: ServiceStateServing, ObservedConfigGeneration: 1}, 0, "", time.Now()); err == nil {
		t.Fatal("expected stale OperationID to be rejected by settlement")
	}

	// OCL-R8-002: Force operation-lock acquisition failure by placing a directory at the lock path.
	rtDir, err := runtimeDirForProfile("default")
	if err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(rtDir, "lock-stop-svc.op.lock")
	if err := os.MkdirAll(lockPath, 0o700); err != nil {
		t.Fatal(err)
	}
	res := stopServiceAuthoritatively(store, rec, k, keyID, serviceOps{})
	if res.LocalStopped || res.Stopped || res.State != "STOP_UNCONFIRMED" {
		t.Fatalf("expected STOP_UNCONFIRMED with LocalStopped=false on lock failure, got %+v", res)
	}
	_ = os.Remove(lockPath)

	// OCL-R8-004: Replace service identity under the same name; stale removal must fail closed.
	staleRec := rec
	if _, err := store.UpdateCAS(rec.Name, 0, func(r *config.ServiceRecord) error {
		r.Identity = &config.HostedServiceIdentity{SchemaVersion: config.CurrentIdentitySchemaVersion, ServiceID: "svc-replacement-2", Name: rec.Name, OwnerKeyID: keyID, RelayID: "https://relay.example"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := stopAndCleanupLocalService(store, staleRec, serviceOps{}); err == nil {
		t.Fatal("expected stale removal with old ServiceID to fail closed")
	}
	stillThere, ok, _ := store.Get(rec.Name)
	if !ok || stillThere.Identity == nil || stillThere.Identity.ServiceID != "svc-replacement-2" {
		t.Fatalf("replacement service was damaged by stale removal: ok=%v rec=%+v", ok, stillThere)
	}
}

func TestAuditR9001_R9003_R9006_R9009_InterruptedApplyingSnapshotStrictOpOwnershipAndProofDeadline(t *testing.T) {
	seedEnrolledProfileForTest(t, "https://relay.example")
	k, keyID, err := loadKeyForProfile("default")
	if err != nil {
		t.Fatal(err)
	}
	store, err := openServices()
	if err != nil {
		t.Fatal(err)
	}

	// OCL-R9-001: Interrupted APPLYING where systemd InvocationID already changed
	// relative to PreviousPublisherInvocationID must advance to AWAITING_PROOF with 0 restarts.
	recInv, err := store.CreateAtomic(config.ServiceRecord{
		Name:                    "inv-changed",
		Type:                    "http",
		LocalURL:                "http://127.0.0.1:4500",
		Profile:                 "default",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        2,
		AppliedConfigGeneration: 1,
		SystemdUnit:             "ocliv-publisher@inv-changed.service",
		Identity:                &config.HostedServiceIdentity{ServiceID: "svc-inv-1", Name: "inv-changed"},
		Reconcile: &config.ReconcileStatus{
			OperationID:                   "op-inv-1",
			Phase:                         config.RebindPhaseApplying,
			PendingRebindGeneration:       2,
			PreviousPublisherPID:          1001,
			PreviousPublisherInvocationID: "11111111111111111111111111111111",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	restarts := 0
	opsInv := serviceOps{
		systemctl: func(args ...string) (string, error) {
			if len(args) > 0 && args[0] == "restart" {
				restarts++
			}
			if len(args) > 0 && args[0] == "is-active" {
				return "active", nil
			}
			if len(args) > 0 && args[0] == "is-enabled" {
				return "enabled", nil
			}
			if len(args) >= 3 && args[0] == "show" && args[2] == "MainPID" {
				return "MainPID=2002\nInvocationID=22222222222222222222222222222222\n", nil
			}
			if len(args) > 0 && args[0] == "show" {
				return "loaded", nil
			}
			return "", nil
		},
	}
	if _, err := executeCoordinatedRebind(store, recInv.Name, ServiceStatusReport{Name: recInv.Name, State: ServiceStateServing}, 1, "", opsInv, time.Now().UTC()); err != nil {
		t.Fatalf("recover changed invocation: %v", err)
	}
	if restarts != 0 {
		t.Fatalf("expected 0 restarts when InvocationID already changed, got %d", restarts)
	}
	afterInv, _, _ := store.Get(recInv.Name)
	if afterInv.Reconcile == nil || afterInv.Reconcile.Phase != config.RebindPhaseAwaitingProof || afterInv.Reconcile.ProofDeadline == "" {
		t.Fatalf("expected AWAITING_PROOF with ProofDeadline, got %+v", afterInv.Reconcile)
	}

	// OCL-R9-003: Unowned settlement (expectedOpID="") must be rejected while active op owns AWAITING_PROOF.
	if _, err := settleServiceReadinessCAS(store, recInv.Name, afterInv.Revision, 2, ServiceStatusReport{Name: recInv.Name, State: ServiceStateServing, ObservedConfigGeneration: 2}, 0, "", time.Now()); err == nil {
		t.Fatal("expected unowned settlement without OperationID to fail while AWAITING_PROOF is active")
	}

	// OCL-R9-006: Empty Profile in runtime evidence must fail closed when profile is non-empty.
	inst, err := writeRuntimeConfigEvidence("default", recInv, runtimeRolePublisher)
	if err != nil {
		t.Fatal(err)
	}
	defer removeRuntimeConfigEvidence("default", recInv.Name, runtimeRolePublisher, inst)
	evPath, _ := runtimeEvidencePath("default", recInv.Name, runtimeRolePublisher)
	evRaw, ok := readRuntimeEvidenceFileRaw(evPath)
	if !ok {
		t.Fatal("expected evidence file readable")
	}
	evRaw.Profile = ""
	b, _ := json.Marshal(evRaw)
	if err := os.WriteFile(evPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := readRuntimeConfigEvidence("default", recInv.Name, runtimeRolePublisher, "svc-inv-1", computeServiceConfigDigest(recInv), 0, ""); ok {
		t.Fatal("expected empty ev.Profile to fail closed when profile='default'")
	}

	// OCL-R9-009: Expired ProofDeadline transitions AWAITING_PROOF -> RECOVERY_NEEDED (PROOF_DEADLINE_EXPIRED) without restarting.
	expiredRec, err := store.CreateAtomic(config.ServiceRecord{
		Name:                    "expired-proof",
		Type:                    "http",
		LocalURL:                "http://127.0.0.1:4501",
		Auth:                    "protected",
		Profile:                 "default",
		RelayURL:                "https://relay.example",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        2,
		AppliedConfigGeneration: 1,
		LeaseID:                 "lse-exp-1",
		PublicURL:               "https://expired.t.relay.example",
		SystemdUnit:             "ocliv-publisher@expired-proof.service",
		Identity:                &config.HostedServiceIdentity{ServiceID: "svc-exp-1", Name: "expired-proof", OwnerKeyID: keyID, RelayID: "https://relay.example"},
		Reconcile: &config.ReconcileStatus{
			OperationID:             "op-exp-1",
			Phase:                   config.RebindPhaseAwaitingProof,
			PendingRebindGeneration: 2,
			ProofDeadline:           time.Now().UTC().Add(-1 * time.Minute).Format(time.RFC3339),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	expRestarts := 0
	opsExp := serviceOps{
		probeLoc:  func(string, time.Duration) error { return nil },
		probeEdge: func(string, time.Duration) (int, error) { return http.StatusOK, nil },
		systemctl: func(args ...string) (string, error) {
			if len(args) > 0 && args[0] == "restart" {
				expRestarts++
			}
			if len(args) > 0 && args[0] == "is-active" {
				return "active", nil
			}
			if len(args) > 0 && args[0] == "is-enabled" {
				return "enabled", nil
			}
			if len(args) > 0 && args[0] == "show" {
				return "loaded", nil
			}
			return "", nil
		},
		mgmtCall: func(_ string, _ *identity.KeyPair, _, method, path string) (int, []byte, error) {
			if method == http.MethodGet && path == "/v1/agent/lease/lse-exp-1/status" {
				return http.StatusOK, []byte(`{"lease_id":"lse-exp-1","port":4501,"access_mode":"protected","status":"ACTIVE","generation":2,"url":"https://expired.t.relay.example","route_live":true,"route_available":true}`), nil
			}
			return http.StatusNotFound, nil, nil
		},
	}
	if _, err := reconcileServiceOnce(store, expiredRec.Name, k, keyID, opsExp, time.Now().UTC()); err != nil {
		t.Fatalf("reconcileServiceOnce expired proof: %v", err)
	}
	if expRestarts != 0 {
		t.Fatalf("expired proof deadline must NOT blindly restart, got %d restarts", expRestarts)
	}
	afterExp, _, _ := store.Get(expiredRec.Name)
	if afterExp.Reconcile == nil || afterExp.Reconcile.Phase != config.RebindPhaseRecoveryNeeded || afterExp.Reconcile.LastErrorCode != "PROOF_DEADLINE_EXPIRED" {
		t.Fatalf("expected RECOVERY_NEEDED/PROOF_DEADLINE_EXPIRED, got %+v", afterExp.Reconcile)
	}
}

func TestAuditR10_CanonicalAuthorityStrictIdentityPartialBackendAndTombstone(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("OCLIV_CONFIG_DIR", filepath.Join(home, ".config", "ocliv"))
	t.Setenv("OCLIV_DATA_DIR", filepath.Join(home, ".local", "share", "ocliv"))

	k, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	keyID := "key-" + string(k.ID())
	store := config.OpenServiceStore(filepath.Join(home, ".config", "ocliv"))

	const validInvA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const validInvB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const validInvBeA = "11111111111111111111111111111111"
	const validInvBeB = "22222222222222222222222222222222"

	// 1. OCL-R10-005: Incomplete or invalid systemd identity responses MUST fail closed
	//    for managed systemd units (never silently fall back).
	t.Setenv("INVOCATION_ID", validInvA)
	idRec, err := store.CreateAtomic(config.ServiceRecord{
		Name:                    "strict-id",
		Type:                    "http",
		LocalURL:                "http://127.0.0.1:4601",
		Auth:                    "protected",
		Profile:                 "default",
		RelayURL:                "https://relay.example",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        2,
		AppliedConfigGeneration: 1,
		LeaseID:                 "lse-strict-1",
		PublicURL:               "https://strict.t.relay.example",
		SystemdUnit:             "ocliv-publisher@strict-id.service",
		Identity:                &config.HostedServiceIdentity{SchemaVersion: 1, ServiceID: "svc-strict-1", Name: "strict-id", OwnerKeyID: keyID, RelayID: "https://relay.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	instStrict, err := writeRuntimeConfigEvidence("default", idRec, runtimeRolePublisher)
	if err != nil {
		t.Fatal(err)
	}
	defer removeRuntimeConfigEvidence("default", idRec.Name, runtimeRolePublisher, instStrict)

	for _, tc := range []struct {
		name     string
		showOut  string
		wantGen  int64
		wantVerf bool
	}{
		{"empty_show_response", "", 0, false},
		{"loadstate_only_no_identity", "loaded", 0, false},
		{"pid_only_missing_invocation", "MainPID=" + strconv.Itoa(os.Getpid()) + "\n", 0, false},
		{"invalid_invocation_id", "MainPID=" + strconv.Itoa(os.Getpid()) + "\nInvocationID=not-hex\n", 0, false},
		{"all_zero_invocation_id", "MainPID=" + strconv.Itoa(os.Getpid()) + "\nInvocationID=00000000000000000000000000000000\n", 0, false},
		{"complete_valid_identity", "MainPID=" + strconv.Itoa(os.Getpid()) + "\nInvocationID=" + validInvA + "\nJob=0\n", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops := serviceOps{
				probeLoc:  func(string, time.Duration) error { return nil },
				probeEdge: func(string, time.Duration) (int, error) { return http.StatusOK, nil },
				systemctl: func(args ...string) (string, error) {
					if len(args) > 0 && args[0] == "is-active" {
						return "active", nil
					}
					if len(args) > 0 && args[0] == "is-enabled" {
						return "enabled", nil
					}
					if len(args) >= 3 && args[0] == "show" && args[2] == "LoadState" {
						return "loaded", nil
					}
					if len(args) >= 3 && args[0] == "show" && args[2] == "MainPID" {
						return tc.showOut, nil
					}
					return "", nil
				},
				mgmtCall: func(_ string, _ *identity.KeyPair, _, method, path string) (int, []byte, error) {
					if method == http.MethodGet && path == "/v1/agent/lease/lse-strict-1/status" {
						return http.StatusOK, []byte(`{"lease_id":"lse-strict-1","port":4601,"access_mode":"protected","status":"ACTIVE","generation":2,"url":"https://strict.t.relay.example","route_live":true,"route_available":true}`), nil
					}
					return http.StatusNotFound, nil, nil
				},
			}
			rep := inspectServiceStatus(idRec, k, keyID, ops)
			if rep.ObservedConfigGeneration != tc.wantGen || rep.CurrentRuntimeVerified != tc.wantVerf {
				t.Fatalf("%s: got (obsGen=%d verified=%v), want (obsGen=%d verified=%v)", tc.name, rep.ObservedConfigGeneration, rep.CurrentRuntimeVerified, tc.wantGen, tc.wantVerf)
			}
		})
	}

	// 2. OCL-R10-001: Multiple reconciliation passes AFTER PROOF_DEADLINE_EXPIRED
	//    must stay INSPECT_ONLY (0 restarts), preserve OperationID, AND accept
	//    late-arriving valid proof to settle cleanly to VERIFIED.
	expRec, err := store.CreateAtomic(config.ServiceRecord{
		Name:                    "late-proof",
		Type:                    "http",
		LocalURL:                "http://127.0.0.1:4602",
		Auth:                    "protected",
		Profile:                 "default",
		RelayURL:                "https://relay.example",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        2,
		AppliedConfigGeneration: 1,
		LeaseID:                 "lse-late-1",
		PublicURL:               "https://late.t.relay.example",
		SystemdUnit:             "ocliv-publisher@late-proof.service",
		Identity:                &config.HostedServiceIdentity{SchemaVersion: 1, ServiceID: "svc-late-1", Name: "late-proof", OwnerKeyID: keyID, RelayID: "https://relay.example"},
		Reconcile: &config.ReconcileStatus{
			OperationID:             "op-late-1",
			OperationKind:           "rebind",
			Phase:                   config.RebindPhaseAwaitingProof,
			PendingRebindGeneration: 2,
			ProofDeadline:           time.Now().UTC().Add(-1 * time.Minute).Format(time.RFC3339),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	lateRestarts := 0
	opsLate := serviceOps{
		probeLoc:  func(string, time.Duration) error { return nil },
		probeEdge: func(string, time.Duration) (int, error) { return http.StatusOK, nil },
		systemctl: func(args ...string) (string, error) {
			if len(args) > 0 && args[0] == "restart" {
				lateRestarts++
			}
			if len(args) > 0 && args[0] == "is-active" {
				return "active", nil
			}
			if len(args) > 0 && args[0] == "is-enabled" {
				return "enabled", nil
			}
			if len(args) >= 3 && args[0] == "show" && args[2] == "LoadState" {
				return "loaded", nil
			}
			if len(args) >= 3 && args[0] == "show" && args[2] == "MainPID" {
				return "MainPID=" + strconv.Itoa(os.Getpid()) + "\nInvocationID=" + validInvA + "\nJob=0\n", nil
			}
			return "", nil
		},
		mgmtCall: func(_ string, _ *identity.KeyPair, _, method, path string) (int, []byte, error) {
			if method == http.MethodGet && path == "/v1/agent/lease/lse-late-1/status" {
				return http.StatusOK, []byte(`{"lease_id":"lse-late-1","port":4602,"access_mode":"protected","status":"ACTIVE","generation":2,"url":"https://late.t.relay.example","route_live":true,"route_available":true}`), nil
			}
			return http.StatusNotFound, nil, nil
		},
	}
	for pass := 0; pass < 4; pass++ {
		if _, err := reconcileServiceOnce(store, expRec.Name, k, keyID, opsLate, time.Now().UTC().Add(time.Duration(pass)*time.Minute)); err != nil {
			t.Fatalf("pass %d failed: %v", pass, err)
		}
	}
	if lateRestarts != 0 {
		t.Fatalf("expected 0 restarts across 4 passes after PROOF_DEADLINE_EXPIRED, got %d", lateRestarts)
	}
	midLate, _, _ := store.Get(expRec.Name)
	if midLate.Reconcile == nil || midLate.Reconcile.OperationID != "op-late-1" ||
		midLate.Reconcile.Phase != config.RebindPhaseRecoveryNeeded ||
		midLate.Reconcile.Disposition != config.RecoveryInspectOnly {
		t.Fatalf("expected INSPECT_ONLY with preserved op-late-1, got %+v", midLate.Reconcile)
	}
	// Late-arriving valid proof must settle cleanly under preserved op-late-1 with 0 restarts!
	instLate, err := writeRuntimeConfigEvidence("default", expRec, runtimeRolePublisher)
	if err != nil {
		t.Fatal(err)
	}
	defer removeRuntimeConfigEvidence("default", expRec.Name, runtimeRolePublisher, instLate)
	if _, err := reconcileServiceOnce(store, expRec.Name, k, keyID, opsLate, time.Now().UTC().Add(10*time.Minute)); err != nil {
		t.Fatalf("late proof settlement pass failed: %v", err)
	}
	if lateRestarts != 0 {
		t.Fatalf("late proof settlement must not trigger restarts, got %d", lateRestarts)
	}
	doneLate, _, _ := store.Get(expRec.Name)
	if doneLate.AppliedConfigGeneration != 2 || doneLate.Reconcile == nil || doneLate.Reconcile.Phase != config.RebindPhaseVerified || doneLate.Reconcile.OperationID != "op-late-1" {
		t.Fatalf("expected late proof to settle gen=2 VERIFIED under op-late-1, got rec=%+v rc=%+v", doneLate, doneLate.Reconcile)
	}

	// 3. OCL-R10-003 & OCL-R10-004:
	//    (a) Missing pre-execution snapshot in interrupted APPLYING must NOT assume nonexecution -> INSPECT_ONLY (0 restarts).
	//    (b) Partial managed-backend execution (backend InvocationID already changed, publisher unchanged) resumes ONLY publisher (0 backend restarts, 1 publisher restart).
	uncertainRec, err := store.CreateAtomic(config.ServiceRecord{
		Name:                    "uncertain-apply",
		Type:                    "http",
		LocalURL:                "http://127.0.0.1:4603",
		Auth:                    "protected",
		Profile:                 "default",
		RelayURL:                "https://relay.example",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        2,
		AppliedConfigGeneration: 1,
		SystemdUnit:             "ocliv-publisher@uncertain-apply.service",
		Identity:                &config.HostedServiceIdentity{SchemaVersion: 1, ServiceID: "svc-unc-1", Name: "uncertain-apply", OwnerKeyID: keyID, RelayID: "https://relay.example"},
		Reconcile: &config.ReconcileStatus{
			OperationID:             "op-unc-1",
			OperationKind:           "rebind",
			Phase:                   config.RebindPhaseApplying,
			PendingRebindGeneration: 2,
			// PreviousPublisherPID and PreviousPublisherInvocationID intentionally empty!
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	uncRestarts := 0
	opsUnc := serviceOps{
		systemctl: func(args ...string) (string, error) {
			if len(args) > 0 && args[0] == "restart" {
				uncRestarts++
			}
			if len(args) > 0 && args[0] == "is-active" {
				return "active", nil
			}
			if len(args) >= 3 && args[0] == "show" && args[2] == "LoadState" {
				return "loaded", nil
			}
			if len(args) >= 3 && args[0] == "show" && args[2] == "MainPID" {
				return "MainPID=5555\nInvocationID=" + validInvA + "\nJob=0\n", nil
			}
			return "", nil
		},
	}
	if executed, err := executeCoordinatedRebind(store, uncertainRec.Name, ServiceStatusReport{Name: uncertainRec.Name}, 1, "", opsUnc, time.Now().UTC()); err != nil || executed || uncRestarts != 0 {
		t.Fatalf("missing snapshot APPLYING must classify uncertain with 0 restarts; got executed=%v restarts=%d err=%v", executed, uncRestarts, err)
	}
	afterUnc, _, _ := store.Get(uncertainRec.Name)
	if afterUnc.Reconcile == nil || afterUnc.Reconcile.Phase != config.RebindPhaseRecoveryNeeded || afterUnc.Reconcile.Disposition != config.RecoveryInspectOnly || afterUnc.Reconcile.LastErrorCode != "APPLYING_OUTCOME_UNCERTAIN" {
		t.Fatalf("expected APPLYING_OUTCOME_UNCERTAIN/INSPECT_ONLY, got %+v", afterUnc.Reconcile)
	}

	partialRec, err := store.CreateAtomic(config.ServiceRecord{
		Name:                    "partial-backend",
		Type:                    "http",
		BackendMode:             config.BackendManaged,
		BackendUnit:             "ocliv-backend@partial-backend.service",
		SystemdUnit:             "ocliv-publisher@partial-backend.service",
		LocalURL:                "http://127.0.0.1:4604",
		Auth:                    "protected",
		Profile:                 "default",
		RelayURL:                "https://relay.example",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        2,
		AppliedConfigGeneration: 1,
		Identity:                &config.HostedServiceIdentity{SchemaVersion: 1, ServiceID: "svc-part-1", Name: "partial-backend", OwnerKeyID: keyID, RelayID: "https://relay.example"},
		Reconcile: &config.ReconcileStatus{
			OperationID:                   "op-part-1",
			OperationKind:                 "rebind",
			Phase:                         config.RebindPhaseApplying,
			BackendStep:                   config.StepVerified,
			PublisherStep:                 config.StepPending,
			PendingRebindGeneration:       2,
			PreviousBackendPID:            3001,
			PreviousBackendInvocationID:   validInvBeA,
			PreviousPublisherPID:          4001,
			PreviousPublisherInvocationID: validInvA,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var restartedUnits []string
	opsPartial := serviceOps{
		systemctl: func(args ...string) (string, error) {
			if len(args) >= 2 && args[0] == "restart" {
				restartedUnits = append(restartedUnits, args[1])
				return "", nil
			}
			if len(args) > 0 && args[0] == "is-active" {
				return "active", nil
			}
			if len(args) >= 3 && args[0] == "show" && args[2] == "LoadState" {
				return "loaded", nil
			}
			if len(args) >= 3 && args[0] == "show" && args[2] == "MainPID" {
				unit := args[len(args)-1]
				if unit == partialRec.BackendUnit {
					// Backend already restarted to new InvocationID!
					return "MainPID=3002\nInvocationID=" + validInvBeB + "\nJob=0\n", nil
				}
				// Publisher affirmatively unchanged from pre-execution snapshot!
				return "MainPID=4001\nInvocationID=" + validInvA + "\nJob=0\n", nil
			}
			return "", nil
		},
	}
	if executed, err := executeCoordinatedRebind(store, partialRec.Name, ServiceStatusReport{Name: partialRec.Name}, 1, "", opsPartial, time.Now().UTC()); err != nil || !executed {
		t.Fatalf("partial backend resume failed: executed=%v err=%v", executed, err)
	}
	if len(restartedUnits) != 1 || restartedUnits[0] != partialRec.SystemdUnit {
		t.Fatalf("partial backend recovery must restart ONLY publisher (not backend again), got %v", restartedUnits)
	}

	// 4. OCL-R10-006: Historical AppliedConfigGeneration == ConfigGeneration WITHOUT
	//    current runtime evidence must report CurrentRuntimeVerified=false,
	//    PendingVerification=true, and MUST NOT mark Phase=VERIFIED or update LastVerifiedAt.
	histRec, err := store.CreateAtomic(config.ServiceRecord{
		Name:                    "hist-unverified",
		Type:                    "mcp",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        3,
		AppliedConfigGeneration: 3,
		LastVerifiedAt:          "2026-01-01T00:00:00Z",
		LastFailure:             "prior-evidence-error",
	})
	if err != nil {
		t.Fatal(err)
	}
	histOutcome, err := settleServiceReadinessCAS(store, histRec.Name, histRec.Revision, 3, ServiceStatusReport{
		Name:                     histRec.Name,
		State:                    ServiceStateServing,
		ObservedConfigGeneration: 0, // Current runtime NOT verified!
	}, 0, "", time.Now().UTC())
	if err != nil {
		t.Fatalf("settle historical unverified failed: %v", err)
	}
	if histOutcome.CurrentRuntimeVerified || !histOutcome.PendingVerification || !histOutcome.ConfigurationApplied {
		t.Fatalf("expected ConfigurationApplied=true CurrentRuntimeVerified=false PendingVerification=true, got %+v", histOutcome)
	}
	if histOutcome.Record.Reconcile == nil || histOutcome.Record.Reconcile.Phase == config.RebindPhaseVerified {
		t.Fatalf("historical application must NOT certify Phase=VERIFIED without current runtime proof: %+v", histOutcome.Record.Reconcile)
	}
	if histOutcome.Record.LastVerifiedAt != "2026-01-01T00:00:00Z" || histOutcome.Record.LastFailure != "prior-evidence-error" {
		t.Fatalf("historical unverified observation must NOT bump LastVerifiedAt or clear LastFailure: %+v", histOutcome.Record)
	}

	// 5. OCL-R10-007: Changing BackendEnvFile contents MUST change computeServiceConfigDigest
	//    without leaking secret values into the digest.
	envFile := filepath.Join(home, "backend.env")
	if err := os.WriteFile(envFile, []byte("API_SECRET=first-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	envRec := config.ServiceRecord{Name: "env-svc", Type: "mcp", BackendMode: config.BackendManaged, BackendEnvFile: envFile}
	d1 := computeServiceConfigDigest(envRec)
	if err := os.WriteFile(envFile, []byte("API_SECRET=second-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d2 := computeServiceConfigDigest(envRec)
	if d1 == d2 || strings.Contains(d1, "first-secret") || strings.Contains(d2, "second-secret") {
		t.Fatalf("env file digest must track effective contents without leaking secrets: d1=%s d2=%s", d1, d2)
	}

	// 6. OCL-R10-009 / OCL-R11-004: Removal tombstone cleanup cleans committed
	//    deletions within the authorized namespace and removes the tombstone.
	oldEnv, err := serviceEnvPath(config.ServiceRecord{Name: "reused-name", Profile: "default"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(oldEnv), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldEnv, []byte("OLD=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tombPath, err := writeRemovalTombstone(RemovalTombstone{
		OperationKind:      "remove",
		Phase:              TombstoneDeletionCommitted,
		ServiceID:          "svc-old-id",
		ServiceName:        "reused-name",
		Profile:            "default",
		RemovalOperationID: "op-rm-old",
		EnvPath:            oldEnv,
		LocalStopped:       true,
		RemoteRemoved:      true,
		CreatedAt:          time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := reconcilePendingRemovalTombstones("default", store); err != nil {
		t.Fatalf("reconcilePendingRemovalTombstones failed: %v", err)
	}
	if _, statErr := os.Stat(oldEnv); !os.IsNotExist(statErr) {
		t.Fatalf("expected tombstone cleanup to remove oldEnv, statErr=%v", statErr)
	}
	if _, statErr := os.Stat(tombPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected completed tombstone to be removed, statErr=%v", statErr)
	}
	_ = validInvB
}

func TestAuditR11_DesiredStartingKeyRotateTombstoneReplacementAndBoundaries(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("OCLIV_CONFIG_DIR", filepath.Join(home, ".config", "ocliv"))
	t.Setenv("OCLIV_DATA_DIR", filepath.Join(home, ".local", "share", "ocliv"))
	t.Setenv("INVOCATION_ID", testSystemdInvocationID)

	k, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	keyID := "key-" + string(k.ID())
	store := config.OpenServiceStore(filepath.Join(home, ".config", "ocliv"))

	// 1. OCL-R11-001: Interrupted DesiredStarting startup MUST be recovered by
	//    reconcileServiceOnce (preserving OperationID and advancing to DesiredEnabled),
	//    NEVER erased by generic DESIRED_NOT_ENABLED diagnostics.
	startRec, err := store.CreateAtomic(config.ServiceRecord{
		Name:              "interrupted-start",
		Type:              "http",
		LocalURL:          "http://127.0.0.1:4701",
		Auth:              "protected",
		Profile:           "default",
		RelayURL:          "https://relay.example",
		DesiredState:      config.DesiredStarting,
		StartupGeneration: 1,
		ConfigGeneration:  1,
		LeaseID:           "lse-start-1",
		PublicURL:         "https://istart.t.relay.example",
		SystemdUnit:       "ocliv-publisher@interrupted-start.service",
		Identity:          &config.HostedServiceIdentity{SchemaVersion: 1, ServiceID: "svc-istart-1", Name: "interrupted-start", OwnerKeyID: keyID, RelayID: "https://relay.example"},
		Reconcile: &config.ReconcileStatus{
			OperationID:             "op-istart-1",
			OperationKind:           "start",
			Phase:                   config.RebindPhaseApplying,
			PublisherStep:           config.StepPending,
			PendingRebindGeneration: 1,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	startedPub := false
	opsStart := serviceOps{
		provision: func(config.ServiceRecord, serviceOps) error { return nil },
		probeLoc:  func(string, time.Duration) error { return nil },
		probeEdge: func(string, time.Duration) (int, error) { return http.StatusOK, nil },
		loginctl:  func(args ...string) (string, error) { return "yes", nil },
		systemctl: func(args ...string) (string, error) {
			if len(args) >= 2 && (args[0] == "start" || args[0] == "restart") {
				startedPub = true
				if cur, ok, _ := store.Get(startRec.Name); ok {
					_, _ = writeRuntimeConfigEvidence("default", cur, runtimeRolePublisher)
				}
				return "", nil
			}
			if len(args) > 0 && args[0] == "is-active" {
				if startedPub {
					return "active", nil
				}
				return "inactive", nil
			}
			if len(args) > 0 && args[0] == "is-enabled" {
				return "enabled", nil
			}
			if len(args) > 0 && args[0] == "show" {
				return mockSystemdShow(args, testSystemdInvocationID), nil
			}
			return "", nil
		},
		mgmtCall: func(_ string, _ *identity.KeyPair, _, method, path string) (int, []byte, error) {
			if method == http.MethodGet && path == "/v1/agent/lease/lse-start-1/status" {
				return http.StatusOK, []byte(`{"lease_id":"lse-start-1","port":4701,"access_mode":"protected","status":"ACTIVE","generation":1,"url":"https://istart.t.relay.example","route_live":true,"route_available":true}`), nil
			}
			return http.StatusOK, []byte(`{}`), nil
		},
	}
	if _, err := reconcileServiceOnce(store, startRec.Name, k, keyID, opsStart, time.Now().UTC()); err != nil {
		t.Fatalf("interrupted DesiredStarting recovery failed: %v", err)
	}
	afterStart, _, _ := store.Get(startRec.Name)
	if afterStart.DesiredState != config.DesiredEnabled || afterStart.Reconcile == nil || afterStart.Reconcile.OperationID != "op-istart-1" || afterStart.Reconcile.Phase != config.RebindPhaseVerified {
		t.Fatalf("expected interrupted DesiredStarting to recover to DesiredEnabled+VERIFIED preserving op-istart-1, got rec=%+v rc=%+v", afterStart, afterStart.Reconcile)
	}

	// 2. OCL-R11-002: Key-rotation restart routed through canonical authority MUST
	//    refuse to restart a disabled or identity-replaced service.
	rotRec, err := store.CreateAtomic(config.ServiceRecord{
		Name:         "rot-disabled",
		Type:         "http",
		Profile:      "default",
		RelayURL:     "https://relay.example",
		DesiredState: config.DesiredDisabled,
		SystemdUnit:  "ocliv-publisher@rot-disabled.service",
		Identity:     &config.HostedServiceIdentity{SchemaVersion: 1, ServiceID: "svc-rot-1", Name: "rot-disabled", OwnerKeyID: keyID, RelayID: "https://relay.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rotRestarts := 0
	opsRot := serviceOps{
		systemctl: func(args ...string) (string, error) {
			if len(args) > 0 && args[0] == "restart" {
				rotRestarts++
			}
			return "", nil
		},
	}
	restarted, err := executeCoordinatedKeyRotateRestart(store, rotRec, "svc-rot-1", "", "https://relay.example", k, keyID, opsRot)
	if err != nil || restarted || rotRestarts != 0 {
		t.Fatalf("disabled service must NEVER be restarted by key rotation: restarted=%v restarts=%d err=%v", restarted, rotRestarts, err)
	}

	// 3. OCL-R11-004: Tombstone safety under BOTH pre-DeleteCAS crash AND replacement service B reusing the same name!
	//    (a) Crash BEFORE DeleteCAS (Phase=LOCAL_RUNTIME_STOPPED): must NOT delete live service A's env or runtime evidence.
	liveRecA, err := store.CreateAtomic(config.ServiceRecord{
		Name:         "tomb-replace",
		Type:         "http",
		Profile:      "default",
		DesiredState: config.DesiredEnabled,
		Identity:     &config.HostedServiceIdentity{SchemaVersion: 1, ServiceID: "svc-A", Name: "tomb-replace", OwnerKeyID: keyID, RelayID: "https://relay.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	envPathShared, err := serviceEnvPath(liveRecA)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(envPathShared), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPathShared, []byte("A_SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	instA, err := writeRuntimeConfigEvidence("default", liveRecA, runtimeRolePublisher)
	if err != nil {
		t.Fatal(err)
	}
	defer removeRuntimeConfigEvidence("default", liveRecA.Name, runtimeRolePublisher, instA)
	preDelTomb, err := writeRemovalTombstone(RemovalTombstone{
		OperationKind:      "remove",
		Phase:              TombstoneLocalStopped, // DeleteCAS has NOT committed!
		ServiceID:          "svc-A",
		ServiceName:        "tomb-replace",
		Profile:            "default",
		RemovalOperationID: "op-pre-del",
		EnvPath:            envPathShared,
		LocalStopped:       true,
		RemoteRemoved:      true,
		CreatedAt:          time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := reconcilePendingRemovalTombstones("default", store); err != nil {
		t.Fatalf("pre-delete tombstone reconcile unexpected err: %v", err)
	}
	if _, serr := os.Stat(envPathShared); serr != nil {
		t.Fatalf("pre-DeleteCAS tombstone MUST NOT delete live service A's env file: %v", serr)
	}
	_ = os.Remove(preDelTomb)

	//    (b) Remove A (DeleteCAS committed), interrupt cleanup, create replacement service B
	//        with SAME name ("tomb-replace") and NEW ServiceID ("svc-B") + B's env + B's runtime evidence.
	if _, err := store.DeleteCAS("tomb-replace", liveRecA.Revision, "svc-A"); err != nil {
		t.Fatal(err)
	}
	liveRecB, err := store.CreateAtomic(config.ServiceRecord{
		Name:         "tomb-replace",
		Type:         "http",
		Profile:      "default",
		DesiredState: config.DesiredEnabled,
		Identity:     &config.HostedServiceIdentity{SchemaVersion: 1, ServiceID: "svc-B", Name: "tomb-replace", OwnerKeyID: keyID, RelayID: "https://relay.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPathShared, []byte("B_SECRET=2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	instB, err := writeRuntimeConfigEvidence("default", liveRecB, runtimeRolePublisher)
	if err != nil {
		t.Fatal(err)
	}
	defer removeRuntimeConfigEvidence("default", liveRecB.Name, runtimeRolePublisher, instB)

	committedTombA, err := writeRemovalTombstone(RemovalTombstone{
		OperationKind:      "remove",
		Phase:              TombstoneDeletionCommitted,
		ServiceID:          "svc-A",
		ServiceName:        "tomb-replace",
		Profile:            "default",
		RemovalOperationID: "op-rm-A",
		EnvPath:            envPathShared,
		LocalStopped:       true,
		RemoteRemoved:      true,
		CreatedAt:          time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := reconcilePendingRemovalTombstones("default", store); err != nil {
		t.Fatalf("replacement-safe tombstone reconcile failed: %v", err)
	}
	// B's env file AND B's runtime evidence MUST survive intact!
	gotEnvB, err := os.ReadFile(envPathShared)
	if err != nil || string(gotEnvB) != "B_SECRET=2\n" {
		t.Fatalf("tombstone for A corrupted/deleted replacement service B's env file: got=%q err=%v", string(gotEnvB), err)
	}
	evPathB, _ := runtimeEvidencePath("default", "tomb-replace", runtimeRolePublisher)
	evB, okB := readRuntimeEvidenceFileRaw(evPathB)
	if !okB || evB.ServiceID != "svc-B" {
		t.Fatalf("tombstone for A deleted replacement service B's runtime evidence: ok=%v ev=%+v", okB, evB)
	}
	if _, serr := os.Stat(committedTombA); !os.IsNotExist(serr) {
		t.Fatalf("expected completed tombstone for A to be unlinked after safe skip, statErr=%v", serr)
	}

	// 4. OCL-R11-006: Canonical admission policy rejects start during active remove,
	//    rejects restart during same-gen APPLYING rebind, and allows stop to supersede.
	rmActive := &config.ReconcileStatus{OperationID: "op-rm-1", OperationKind: "remove", Phase: config.RebindPhaseApplying}
	if adm := evaluateOperationAdmission(rmActive, "start", 1); adm.Action != AdmissionRejectConflict {
		t.Fatalf("expected start rejected during active remove, got %+v", adm)
	}
	rebindActive := &config.ReconcileStatus{OperationID: "op-rb-1", OperationKind: "rebind", Phase: config.RebindPhaseApplying, PendingRebindGeneration: 2}
	if adm := evaluateOperationAdmission(rebindActive, "restart", 2); adm.Action != AdmissionRejectConflict {
		t.Fatalf("expected restart rejected during same-gen APPLYING rebind, got %+v", adm)
	}
	if adm := evaluateOperationAdmission(rebindActive, "stop", 2); adm.Action != AdmissionSupersedeExisting || adm.ExistingOperationID != "op-rb-1" {
		t.Fatalf("expected stop to supersede active rebind, got %+v", adm)
	}

	// 5. OCL-R11-008: Same-generation restart in AWAITING_PROOF enforces ProofDeadline!
	sameGenRec, err := store.CreateAtomic(config.ServiceRecord{
		Name:                    "same-gen-deadline",
		Type:                    "http",
		LocalURL:                "http://127.0.0.1:4702",
		Auth:                    "protected",
		Profile:                 "default",
		RelayURL:                "https://relay.example",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        2,
		AppliedConfigGeneration: 2, // Same generation!
		LeaseID:                 "lse-same-1",
		PublicURL:               "https://same.t.relay.example",
		SystemdUnit:             "ocliv-publisher@same-gen-deadline.service",
		Identity:                &config.HostedServiceIdentity{SchemaVersion: 1, ServiceID: "svc-same-1", Name: "same-gen-deadline", OwnerKeyID: keyID, RelayID: "https://relay.example"},
		Reconcile: &config.ReconcileStatus{
			OperationID:             "op-same-1",
			OperationKind:           "restart",
			Phase:                   config.RebindPhaseAwaitingProof,
			PendingRebindGeneration: 2,
			ProofDeadline:           time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sameRestarts := 0
	opsSame := serviceOps{
		probeLoc:  func(string, time.Duration) error { return nil },
		probeEdge: func(string, time.Duration) (int, error) { return http.StatusOK, nil },
		systemctl: func(args ...string) (string, error) {
			if len(args) > 0 && args[0] == "restart" {
				sameRestarts++
			}
			if len(args) > 0 && args[0] == "is-active" {
				return "active", nil
			}
			if len(args) > 0 && args[0] == "is-enabled" {
				return "enabled", nil
			}
			if len(args) > 0 && args[0] == "show" {
				return mockSystemdShow(args, testSystemdInvocationID), nil
			}
			return "", nil
		},
		mgmtCall: func(_ string, _ *identity.KeyPair, _, method, path string) (int, []byte, error) {
			if method == http.MethodGet && path == "/v1/agent/lease/lse-same-1/status" {
				return http.StatusOK, []byte(`{"lease_id":"lse-same-1","port":4702,"access_mode":"protected","status":"ACTIVE","generation":2,"url":"https://same.t.relay.example","route_live":true,"route_available":true}`), nil
			}
			return http.StatusNotFound, nil, nil
		},
	}
	if _, err := reconcileServiceOnce(store, sameGenRec.Name, k, keyID, opsSame, time.Now().UTC()); err != nil {
		t.Fatalf("same-gen deadline reconcile failed: %v", err)
	}
	if sameRestarts != 0 {
		t.Fatalf("same-gen expired proof deadline must not restart, got %d", sameRestarts)
	}
	afterSame, _, _ := store.Get(sameGenRec.Name)
	if afterSame.Reconcile == nil || afterSame.Reconcile.Phase != config.RebindPhaseRecoveryNeeded || afterSame.Reconcile.Disposition != config.RecoveryInspectOnly || afterSame.Reconcile.LastErrorCode != "PROOF_DEADLINE_EXPIRED" {
		t.Fatalf("expected same-gen restart ProofDeadline -> RECOVERY_NEEDED/INSPECT_ONLY/PROOF_DEADLINE_EXPIRED, got %+v", afterSame.Reconcile)
	}

	// 6. OCL-R11-011: Schema v2 managed-backend runtime evidence missing ChildPID must fail closed!
	beRec := config.ServiceRecord{
		Name:             "be-schema2",
		Type:             "mcp",
		Profile:          "default",
		BackendMode:      config.BackendManaged,
		BackendExec:      "/bin/true",
		ConfigGeneration: 1,
		Identity:         &config.HostedServiceIdentity{ServiceID: "svc-be-s2", Name: "be-schema2"},
	}
	beInst, err := writeRuntimeConfigEvidenceWithOpts("default", beRec, runtimeRoleBackend, RuntimeEvidenceOptions{
		ExecPath:     "/bin/true",
		ChildPID:     os.Getpid(),
		ChildStartID: func() string { s, _ := readProcessStartID(os.Getpid()); return s }(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer removeRuntimeConfigEvidence("default", beRec.Name, runtimeRoleBackend, beInst)
	beEvPath, _ := runtimeEvidencePath("default", beRec.Name, runtimeRoleBackend)
	beEv, ok := readRuntimeEvidenceFileRaw(beEvPath)
	if !ok || beEv.SchemaVersion != currentEvidenceSchemaVersion {
		t.Fatalf("expected schema v2 backend evidence, got ok=%v ev=%+v", ok, beEv)
	}
	// Corrupt ChildPID to 0 while keeping SchemaVersion=2 -> MUST fail closed!
	beEv.ChildPID = 0
	rawCorrupt, _ := json.Marshal(beEv)
	if err := os.WriteFile(beEvPath, rawCorrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := readRuntimeConfigEvidence("default", beRec.Name, runtimeRoleBackend, "svc-be-s2", computeServiceConfigDigest(beRec), 0, ""); ok {
		t.Fatal("schema v2 managed-backend evidence without ChildPID MUST fail closed")
	}

	// 7. ARCH-001: Architectural boundary check — NO direct lifecycle
	//    ops.systemctl("start"|"restart"|"stop") calls in cli_auth.go,
	//    control_center.go, cli_mcp_manage.go, or service_reconcile.go!
	for _, fname := range []string{"cli_auth.go", "control_center.go", "cli_mcp_manage.go", "service_reconcile.go"} {
		src, rerr := os.ReadFile(fname)
		if rerr != nil {
			t.Fatalf("read %s: %v", fname, rerr)
		}
		text := string(src)
		for _, forbidden := range []string{`systemctl("start"`, `systemctl("restart"`, `systemctl("stop"`} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("ARCH-001 violation: %s contains direct lifecycle %s outside canonical coordinator", fname, forbidden)
			}
		}
	}
}

func TestAuditR12_SameGenRestartRecoveryAndTombstoneCommitBoundary(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("OCLIV_CONFIG_DIR", filepath.Join(home, ".config", "ocliv"))
	t.Setenv("OCLIV_DATA_DIR", filepath.Join(home, ".local", "share", "ocliv"))
	store := config.OpenServiceStore(filepath.Join(home, ".config", "ocliv"))

	// R12-002: interrupted SAME-generation restart (Applied == Config) with a
	// runtime that never changed and no submitted step is NOT left in APPLYING.
	rec, err := store.CreateAtomic(config.ServiceRecord{
		Name: "same-gen-restart", Type: "http", Profile: "default",
		DesiredState: config.DesiredEnabled, ConfigGeneration: 2, AppliedConfigGeneration: 2,
		SystemdUnit: "ocliv-publisher@same-gen-restart.service",
		Reconcile: &config.ReconcileStatus{
			OperationID: "op-sgr-1", OperationKind: "restart", Phase: config.RebindPhaseApplying,
			PublisherStep: config.StepPending, PendingRebindGeneration: 2,
			PreviousPublisherPID: 777, PreviousPublisherInvocationID: testSystemdInvocationID,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	restarts := 0
	ops := serviceOps{systemctl: func(args ...string) (string, error) {
		if len(args) > 0 && args[0] == "restart" {
			restarts++
		}
		if len(args) > 0 && args[0] == "is-active" {
			return "active", nil
		}
		if len(args) >= 3 && args[0] == "show" && args[2] == "MainPID" {
			return "MainPID=777\nInvocationID=" + testSystemdInvocationID + "\nJob=0\n", nil
		}
		return "loaded", nil
	}}
	if err := recoverInterruptedSameGenOperation(store, rec, ops, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	after, _, _ := store.Get(rec.Name)
	// OCL-R13-010: Proven-unexecuted restart whose old runtime stays healthy MUST
	// resume the admitted restart (preserving OperationID) instead of substituting
	// a generic healthy-runtime check.
	if restarts != 1 || after.Reconcile.OperationID != "op-sgr-1" || after.Reconcile.Phase != config.RebindPhaseAwaitingProof || after.Reconcile.LastErrorCode != "RECOVERED_RESUMED_AWAITING_PROOF" {
		t.Fatalf("expected preserved op + resumed restart -> AWAITING_PROOF with 1 restart, got restarts=%d %+v", restarts, after.Reconcile)
	}

	// OCL-R13-011: Managed restart with backend already replaced (PID 999 != 888)
	// and publisher proven unexecuted (PID 777 == 777) resumes ONLY publisher restart.
	recManaged, err := store.CreateAtomic(config.ServiceRecord{
		Name: "same-gen-managed", Profile: "default", Type: "mcp", Auth: "ocliv-managed",
		DesiredState: config.DesiredEnabled, ConfigGeneration: 2, AppliedConfigGeneration: 2,
		SystemdUnit: "ocliv-publisher@same-gen-managed.service",
		BackendMode: config.BackendManaged, BackendUnit: "ocliv-backend@same-gen-managed.service",
		Reconcile: &config.ReconcileStatus{
			OperationID: "op-sgm-1", OperationKind: "restart", Phase: config.RebindPhaseApplying,
			BackendStep: config.StepVerified, PublisherStep: config.StepPending, PendingRebindGeneration: 2,
			PreviousPublisherPID: 777, PreviousPublisherInvocationID: testSystemdInvocationID,
			PreviousBackendPID: 888, PreviousBackendInvocationID: testSystemdInvocationID,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	pubRestarts, beRestarts := 0, 0
	managedOps := serviceOps{systemctl: func(args ...string) (string, error) {
		if len(args) >= 2 && args[0] == "restart" {
			if strings.Contains(args[1], "backend") {
				beRestarts++
			} else {
				pubRestarts++
			}
		}
		if len(args) > 0 && args[0] == "is-active" {
			return "active", nil
		}
		if len(args) >= 3 && args[0] == "show" && args[2] == "MainPID" {
			if strings.Contains(args[len(args)-1], "backend") {
				return "MainPID=999\nInvocationID=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\nJob=0\n", nil
			}
			return "MainPID=777\nInvocationID=" + testSystemdInvocationID + "\nJob=0\n", nil
		}
		return "loaded", nil
	}}
	if err := recoverInterruptedSameGenOperation(store, recManaged, managedOps, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	afterManaged, _, _ := store.Get(recManaged.Name)
	if beRestarts != 0 || pubRestarts != 1 || afterManaged.Reconcile.OperationID != "op-sgm-1" || afterManaged.Reconcile.Phase != config.RebindPhaseAwaitingProof {
		t.Fatalf("expected 0 backend restarts + 1 publisher restart + AWAITING_PROOF, got be=%d pub=%d %+v", beRestarts, pubRestarts, afterManaged.Reconcile)
	}

	// R12-006: tombstone persisted at LOCAL_RUNTIME_STOPPED, DeleteCAS committed
	// (record absent), crash before RECORD_DELETION_COMMITTED => cleanup recovered.
	envPath, err := serviceEnvPath(config.ServiceRecord{Name: "gone-svc", Profile: "default"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(envPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tp, err := writeRemovalTombstone(RemovalTombstone{
		OperationKind: "remove", Phase: TombstoneLocalStopped, ServiceID: "svc-gone",
		ServiceName: "gone-svc", Profile: "default", RemovalOperationID: "op-gone",
		EnvPath: envPath, LocalStopped: true, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := reconcilePendingRemovalTombstones("default", store); err != nil {
		t.Fatal(err)
	}
	if _, serr := os.Stat(envPath); !os.IsNotExist(serr) {
		t.Fatalf("outstanding cleanup after post-DeleteCAS crash must be recovered, statErr=%v", serr)
	}
	if _, serr := os.Stat(tp); !os.IsNotExist(serr) {
		t.Fatalf("completed tombstone must be unlinked, statErr=%v", serr)
	}
	if pendingRemovalTombstoneCount("default") != 0 {
		t.Fatal("expected zero outstanding tombstones")
	}
}
