package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/config"
)

// TestAuditR14_010_011_012_LifecycleRecoveryAndSettlement qualifies:
//   - OCL-R14-010: Pending backend transition (activating / active job) is
//     classified IN_PROGRESS and NEVER treated as completed/ready backend
//     execution permitting publisher resume.
//   - OCL-R14-011: Nonexecution predicate requires affirmative StepPending (or
//     legacy ""); StepUncertain is NEVER eligible for reexecution.
//   - OCL-R14-012: Operation-specific final settlement evidence rejects settling
//     a restart when runtime still matches pre-restart InvocationID, and rejects
//     settling a key rotation when observed key_id differs from the intended key.
func TestAuditR14_010_011_012_LifecycleRecoveryAndSettlement(t *testing.T) {
	store := config.OpenServiceStore(t.TempDir())
	now := time.Now().UTC()

	const (
		oldPubInv = "11111111111111111111111111111111"
		newPubInv = "22222222222222222222222222222222"
		oldBeInv  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		newBeInv  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)

	// 1. OCL-R14-010: Managed backend in activating (pending transition) state
	//    must NOT permit publisher resume!
	recPendingBE := config.ServiceRecord{
		Name:                    "svc-r14-010",
		Profile:                 "default",
		DesiredState:            config.DesiredEnabled,
		BackendMode:             config.BackendManaged,
		BackendUnit:             "svc-r14-010-be.service",
		SystemdUnit:             "svc-r14-010-pub.service",
		ConfigGeneration:        2,
		AppliedConfigGeneration: 2,
		Reconcile: &config.ReconcileStatus{
			OperationID:                   "op-r14-010",
			OperationKind:                 "restart",
			Phase:                         config.RebindPhaseApplying,
			BackendStep:                   config.StepSubmitted,
			PublisherStep:                 config.StepPending,
			PreviousPublisherPID:          101,
			PreviousPublisherInvocationID: oldPubInv,
			PreviousBackendPID:            201,
			PreviousBackendInvocationID:   oldBeInv,
			PendingRebindGeneration:       2,
		},
	}
	if err := store.Put(recPendingBE); err != nil {
		t.Fatal(err)
	}
	pubRestarts := 0
	beRestarts := 0
	opsPendingBE := serviceOps{
		systemctl: func(args ...string) (string, error) {
			if len(args) > 0 && args[0] == "is-active" {
				unit := args[len(args)-1]
				if unit == recPendingBE.SystemdUnit {
					return "active", nil
				}
				return "activating", nil
			}
			if len(args) >= 3 && args[0] == "show" && args[2] == "MainPID" {
				unit := args[len(args)-1]
				if unit == recPendingBE.SystemdUnit {
					return "MainPID=101\nInvocationID=" + oldPubInv + "\nJob=0\n", nil
				}
				return "MainPID=0\nInvocationID=\nJob=42\n", nil
			}
			if len(args) > 0 && args[0] == "restart" {
				unit := args[len(args)-1]
				if unit == recPendingBE.SystemdUnit {
					pubRestarts++
				} else if unit == recPendingBE.BackendUnit {
					beRestarts++
				}
				return "", nil
			}
			return "loaded", nil
		},
	}
	if err := recoverInterruptedSameGenOperation(store, recPendingBE, opsPendingBE, now); err != nil {
		t.Fatalf("recoverInterruptedSameGenOperation (pending BE): %v", err)
	}
	if pubRestarts != 0 || beRestarts != 0 {
		t.Fatalf("OCL-R14-010 violated: pending backend transition triggered restarts pub=%d be=%d", pubRestarts, beRestarts)
	}
	afterPendingBE, ok, err := store.Get(recPendingBE.Name)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if afterPendingBE.Reconcile.Phase != config.RebindPhaseApplying || afterPendingBE.Reconcile.LastErrorCode != "BACKEND_TRANSITION_IN_PROGRESS" {
		t.Fatalf("expected deferred APPLYING with BACKEND_TRANSITION_IN_PROGRESS, got phase=%s code=%s",
			afterPendingBE.Reconcile.Phase, afterPendingBE.Reconcile.LastErrorCode)
	}

	// 2. OCL-R14-011: StepUncertain must NOT satisfy nonexecution predicate!
	recUncertain := config.ServiceRecord{
		Name:                    "svc-r14-011",
		Profile:                 "default",
		DesiredState:            config.DesiredEnabled,
		BackendMode:             config.BackendAttached,
		SystemdUnit:             "svc-r14-011-pub.service",
		ConfigGeneration:        2,
		AppliedConfigGeneration: 2,
		Reconcile: &config.ReconcileStatus{
			OperationID:                   "op-r14-011",
			OperationKind:                 "restart",
			Phase:                         config.RebindPhaseApplying,
			PublisherStep:                 config.StepUncertain,
			PreviousPublisherPID:          101,
			PreviousPublisherInvocationID: oldPubInv,
			PendingRebindGeneration:       2,
		},
	}
	if err := store.Put(recUncertain); err != nil {
		t.Fatal(err)
	}
	uncertainRestarts := 0
	opsUncertain := serviceOps{
		systemctl: func(args ...string) (string, error) {
			if len(args) > 0 && args[0] == "is-active" {
				return "active", nil
			}
			if len(args) >= 3 && args[0] == "show" && args[2] == "MainPID" {
				return "MainPID=101\nInvocationID=" + oldPubInv + "\nJob=0\n", nil
			}
			if len(args) > 0 && args[0] == "restart" {
				uncertainRestarts++
			}
			return "loaded", nil
		},
	}
	if err := recoverInterruptedSameGenOperation(store, recUncertain, opsUncertain, now); err != nil {
		t.Fatalf("recoverInterruptedSameGenOperation (StepUncertain): %v", err)
	}
	if uncertainRestarts != 0 {
		t.Fatalf("OCL-R14-011 violated: StepUncertain triggered %d restarts", uncertainRestarts)
	}
	afterUnc, _, _ := store.Get(recUncertain.Name)
	if afterUnc.Reconcile.Phase != config.RebindPhaseRecoveryNeeded || afterUnc.Reconcile.Disposition != config.RecoveryInspectOnly {
		t.Fatalf("expected RecoveryNeeded/InspectOnly for StepUncertain, got phase=%s disp=%s",
			afterUnc.Reconcile.Phase, afterUnc.Reconcile.Disposition)
	}

	// 3. OCL-R14-012: Operation-specific settlement proof for restart and key_rotate.
	recRestart := config.ServiceRecord{
		Name:                    "svc-r14-012-restart",
		Profile:                 "default",
		DesiredState:            config.DesiredEnabled,
		BackendMode:             config.BackendManaged,
		ConfigGeneration:        3,
		AppliedConfigGeneration: 3,
		Reconcile: &config.ReconcileStatus{
			OperationID:                   "op-r14-012-r",
			OperationKind:                 "restart",
			Phase:                         config.RebindPhaseAwaitingProof,
			PreviousPublisherPID:          101,
			PreviousPublisherInvocationID: oldPubInv,
			PreviousBackendPID:            201,
			PreviousBackendInvocationID:   oldBeInv,
			PendingRebindGeneration:       3,
		},
	}
	if err := store.Put(recRestart); err != nil {
		t.Fatal(err)
	}
	recRestart, _, err = store.Get(recRestart.Name)
	if err != nil {
		t.Fatal(err)
	}
	// Same pre-restart InvocationID must NOT settle to VERIFIED even when ConfigGeneration matches!
	staleRep := ServiceStatusReport{
		State:                    ServiceStateServing,
		ObservedConfigGeneration: 3,
		PublisherPID:             101,
		PublisherInvocationID:    oldPubInv,
		BackendUnitState:         "active",
		BackendPID:               202,
		BackendInvocationID:      newBeInv,
	}
	outStale, err := settleServiceReadinessForOpCAS(store, recRestart.Name, recRestart.Revision, "op-r14-012-r", 3, staleRep, 1, "https://app.test", now)
	if err != nil {
		t.Fatalf("settle stale restart: %v", err)
	}
	if outStale.CurrentRuntimeVerified || outStale.Record.Reconcile.Phase == config.RebindPhaseVerified {
		t.Fatalf("OCL-R14-012 violated: restart settled VERIFIED on pre-restart invocation_id: %+v", outStale.Record.Reconcile)
	}
	if !strings.Contains(outStale.Record.Reconcile.LastErrorCode, "OPERATION_EVIDENCE_PENDING") {
		t.Fatalf("expected OPERATION_EVIDENCE_PENDING, got %q", outStale.Record.Reconcile.LastErrorCode)
	}

	// Once new publisher + backend InvocationIDs are observed, settlement succeeds!
	freshRep := staleRep
	freshRep.PublisherPID = 102
	freshRep.PublisherInvocationID = newPubInv
	outFresh, err := settleServiceReadinessForOpCAS(store, recRestart.Name, outStale.Record.Revision, "op-r14-012-r", 3, freshRep, 1, "https://app.test", now)
	if err != nil {
		t.Fatalf("settle fresh restart: %v", err)
	}
	if !outFresh.CurrentRuntimeVerified || outFresh.Record.Reconcile.Phase != config.RebindPhaseVerified {
		t.Fatalf("expected VERIFIED with fresh restart evidence, got phase=%s verified=%v",
			outFresh.Record.Reconcile.Phase, outFresh.CurrentRuntimeVerified)
	}

	// OCL-R15-011: Missing current publisher invocation_id MUST NOT settle restart!
	missingInvRep := freshRep
	missingInvRep.PublisherInvocationID = ""
	if ok, reason := operationSettlementEvidenceSatisfied(&recRestart, missingInvRep); ok || !strings.Contains(reason, "missing current publisher invocation_id") {
		t.Fatalf("OCL-R15-011 violated: restart accepted missing publisher invocation_id: ok=%v reason=%q", ok, reason)
	}

	// Key rotation settlement rejects attachment under old key_id, rejects
	// missing ObservedKeyID (OCL-R15-011/012), and settles when ObservedKeyID
	// matches the immutable IntendedKeyID persisted on the operation.
	recRotate := config.ServiceRecord{
		Name:                    "svc-r14-012-rotate",
		Profile:                 "default",
		DesiredState:            config.DesiredEnabled,
		ConfigGeneration:        2,
		AppliedConfigGeneration: 2,
		Identity:                &config.HostedServiceIdentity{OwnerKeyID: "key-new-intended"},
		Reconcile: &config.ReconcileStatus{
			OperationID:                   "op-r14-012-k",
			OperationKind:                 "key_rotate",
			Phase:                         config.RebindPhaseAwaitingProof,
			IntendedKeyID:                 "key-new-intended",
			PreviousPublisherInvocationID: oldPubInv,
			PendingRebindGeneration:       2,
		},
	}
	if err := store.Put(recRotate); err != nil {
		t.Fatal(err)
	}
	recRotate, _, err = store.Get(recRotate.Name)
	if err != nil {
		t.Fatal(err)
	}
	// Missing ObservedKeyID must stay pending.
	missingKeyRep := ServiceStatusReport{
		State:                    ServiceStateServing,
		ObservedConfigGeneration: 2,
		PublisherInvocationID:    newPubInv,
		ObservedKeyID:            "",
	}
	outMissingKey, err := settleServiceReadinessForOpCAS(store, recRotate.Name, recRotate.Revision, "op-r14-012-k", 2, missingKeyRep, 1, "https://app.test", now)
	if err != nil {
		t.Fatalf("settle missing key: %v", err)
	}
	if outMissingKey.CurrentRuntimeVerified || outMissingKey.Record.Reconcile.Phase == config.RebindPhaseVerified {
		t.Fatalf("OCL-R15-011 violated: key_rotate settled without ObservedKeyID: %+v", outMissingKey.Record.Reconcile)
	}

	// Wrong (old) key must stay pending.
	wrongKeyRep := missingKeyRep
	wrongKeyRep.ObservedKeyID = "key-old-wrong"
	outWrongKey, err := settleServiceReadinessForOpCAS(store, recRotate.Name, outMissingKey.Record.Revision, "op-r14-012-k", 2, wrongKeyRep, 1, "https://app.test", now)
	if err != nil {
		t.Fatalf("settle wrong key: %v", err)
	}
	if outWrongKey.CurrentRuntimeVerified || outWrongKey.Record.Reconcile.Phase == config.RebindPhaseVerified {
		t.Fatalf("OCL-R14-012 violated: key_rotate settled under wrong key_id: %+v", outWrongKey.Record.Reconcile)
	}

	// Legacy ObservedKeyID alone (without confirmed AttachmentVerified +
	// AuthenticatedKeyID + AttachedSessionID + SessionGeneration) must stay pending (OCL-R19-007).
	legacyOnlyRep := missingKeyRep
	legacyOnlyRep.ObservedKeyID = "key-new-intended"
	outLegacyOnly, err := settleServiceReadinessForOpCAS(store, recRotate.Name, outWrongKey.Record.Revision, "op-r14-012-k", 2, legacyOnlyRep, 1, "https://app.test", now)
	if err != nil {
		t.Fatalf("settle legacy-only key: %v", err)
	}
	if outLegacyOnly.CurrentRuntimeVerified || outLegacyOnly.Record.Reconcile.Phase == config.RebindPhaseVerified {
		t.Fatalf("OCL-R19-007 violated: key_rotate settled via legacy ObservedKeyID without confirmed attachment: %+v", outLegacyOnly.Record.Reconcile)
	}

	// Confirmed attachment under the intended new key completes the operation.
	goodKeyRep := missingKeyRep
	goodKeyRep.ObservedKeyID = "key-new-intended"
	goodKeyRep.AuthenticatedKeyID = "key-new-intended"
	goodKeyRep.AttachedSessionID = "sess-r14-012-k"
	goodKeyRep.SessionGeneration = 2
	goodKeyRep.AttachmentVerified = true
	outGoodKey, err := settleServiceReadinessForOpCAS(store, recRotate.Name, outLegacyOnly.Record.Revision, "op-r14-012-k", 2, goodKeyRep, 1, "https://app.test", now)
	if err != nil {
		t.Fatalf("settle intended key: %v", err)
	}
	if !outGoodKey.CurrentRuntimeVerified || outGoodKey.Record.Reconcile.Phase != config.RebindPhaseVerified {
		t.Fatalf("expected VERIFIED when confirmed attachment matches IntendedKeyID, got phase=%s verified=%v",
			outGoodKey.Record.Reconcile.Phase, outGoodKey.CurrentRuntimeVerified)
	}
}
