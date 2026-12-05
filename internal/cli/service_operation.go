package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/identity"
)

const defaultOperationProofTimeout = 5 * time.Minute

// withServiceOperationLock serializes conflicting cross-process external
// lifecycle side effects (start, restart, stop, disable, remove, forget-local,
// key-rotate, rebind, recovery, rollback) per service without holding the
// global service-store lock during long readiness probes (OCL-R6-006,
// OCL-R7-001, ARCH-001).
func withServiceOperationLock(profile, name string, fn func() error) error {
	return withServiceFlock(profile, name, "op", fn)
}

// startManagedBackendStrict starts a managed backend unit and returns a
// classified error on failure instead of silently discarding systemctl output
// (OCL-R7-004).
func startManagedBackendStrict(rec config.ServiceRecord, ops serviceOps) error {
	if rec.BackendMode != config.BackendManaged || rec.BackendUnit == "" {
		return nil
	}
	if outStr, err := ops.systemctl("start", rec.BackendUnit); err != nil {
		return fmt.Errorf("managed backend start %s failed: %w (%s)", rec.BackendUnit, err, strings.TrimSpace(outStr))
	}
	return nil
}

// unitMatchesSnapshot is the affirmative nonexecution predicate (OCL-R10-003):
// it returns true ONLY when a complete pre-execution snapshot exists AND the
// live systemd unit currently proves complete verified identity matching that
// exact snapshot with no pending job or lifecycle transition. Missing or
// incomplete evidence NEVER counts as proof of nonexecution.
func unitMatchesSnapshot(cur UnitInspection, prevPID int, prevInv string) bool {
	if prevPID <= 0 || !validInvocationID(prevInv) {
		return false
	}
	if !cur.HasVerifiedIdentity() {
		return false
	}
	if cur.HasPendingTransition() {
		return false
	}
	return cur.MainPID == prevPID && cur.InvocationID == prevInv
}

// unitChangedFromSnapshot reports whether the live unit shows an observable
// MainPID or InvocationID change relative to the pre-execution snapshot.
func unitChangedFromSnapshot(cur UnitInspection, prevPID int, prevInv string) bool {
	if validInvocationID(prevInv) && validInvocationID(cur.InvocationID) && cur.InvocationID != prevInv {
		return true
	}
	if prevPID > 0 && cur.MainPID > 0 && cur.MainPID != prevPID {
		return true
	}
	return false
}

// AdmissionAction classifies how an incoming lifecycle request interacts with
// an existing durable operation (OCL-R11-006).
type AdmissionAction string

const (
	AdmissionAdmitNew            AdmissionAction = "ADMIT_NEW"
	AdmissionSupersedeExisting   AdmissionAction = "SUPERSEDE_EXISTING"
	AdmissionRecoverExisting     AdmissionAction = "RECOVER_EXISTING"
	AdmissionContinueVerify      AdmissionAction = "CONTINUE_VERIFY"
	AdmissionInspectOnlyExisting AdmissionAction = "INSPECT_ONLY"
	AdmissionRejectConflict      AdmissionAction = "REJECT_CONFLICT"
)

type OperationAdmission struct {
	Action              AdmissionAction
	ExistingOperationID string
	SupersessionReason  string
	ConflictDetail      string
}

// evaluateOperationAdmission enforces the single canonical admission and
// supersession policy across all lifecycle operation kinds so an incoming
// request can never silently erase an unresolved admitted operation
// (OCL-R11-006).
func evaluateOperationAdmission(cur *config.ReconcileStatus, incomingKind string, incomingGen int64) OperationAdmission {
	if cur == nil || cur.OperationID == "" || cur.Phase == "" || cur.Phase == config.RebindPhaseVerified {
		return OperationAdmission{Action: AdmissionAdmitNew}
	}
	isShutdownKind := incomingKind == "stop" || incomingKind == "remove" || incomingKind == "forget_local"
	existingIsRemoval := cur.OperationKind == "remove" || cur.OperationKind == "forget_local"

	// An active removal operation blocks all non-removal lifecycle starts/restarts.
	if existingIsRemoval && cur.Phase == config.RebindPhaseApplying && !isShutdownKind {
		return OperationAdmission{
			Action:              AdmissionRejectConflict,
			ExistingOperationID: cur.OperationID,
			ConflictDetail:      fmt.Sprintf("cannot admit %s while %s operation %s is APPLYING", incomingKind, cur.OperationKind, cur.OperationID),
		}
	}

	// Higher-priority shutdown / removal explicitly supersedes any enabled-path op.
	if isShutdownKind {
		if cur.Phase == config.RebindPhaseApplying || cur.Phase == config.RebindPhaseAwaitingProof || cur.Phase == config.RebindPhaseRecoveryNeeded {
			return OperationAdmission{
				Action:              AdmissionSupersedeExisting,
				ExistingOperationID: cur.OperationID,
				SupersessionReason:  fmt.Sprintf("%s superseded %s operation in phase %s", incomingKind, cur.OperationKind, cur.Phase),
			}
		}
		return OperationAdmission{Action: AdmissionAdmitNew}
	}

	// Same-operation start/restart idempotency & recovery.
	if incomingKind == "start" && cur.OperationKind == "start" {
		if cur.Phase == config.RebindPhaseApplying {
			return OperationAdmission{
				Action:              AdmissionRecoverExisting,
				ExistingOperationID: cur.OperationID,
			}
		}
		if cur.Phase == config.RebindPhaseAwaitingProof && (incomingGen <= 0 || cur.PendingRebindGeneration == incomingGen) {
			return OperationAdmission{
				Action:              AdmissionContinueVerify,
				ExistingOperationID: cur.OperationID,
			}
		}
	}

	// Restart while rebind is APPLYING for the same generation must not silently overwrite rebind.
	if incomingKind == "restart" && cur.OperationKind == "rebind" && cur.Phase == config.RebindPhaseApplying {
		if incomingGen > 0 && cur.PendingRebindGeneration == incomingGen {
			return OperationAdmission{
				Action:              AdmissionRejectConflict,
				ExistingOperationID: cur.OperationID,
				ConflictDetail:      fmt.Sprintf("cannot start independent restart while rebind operation %s is APPLYING for generation %d", cur.OperationID, incomingGen),
			}
		}
		return OperationAdmission{
			Action:              AdmissionSupersedeExisting,
			ExistingOperationID: cur.OperationID,
			SupersessionReason:  fmt.Sprintf("restart superseded older rebind gen %d with gen %d", cur.PendingRebindGeneration, incomingGen),
		}
	}

	// Uncertain / INSPECT_ONLY operations must not be blindly re-executed by ordinary recovery.
	if incomingKind == "recovery" && cur.Phase == config.RebindPhaseRecoveryNeeded &&
		(cur.Disposition == config.RecoveryInspectOnly || cur.Disposition == config.RecoveryManual) {
		return OperationAdmission{
			Action:              AdmissionInspectOnlyExisting,
			ExistingOperationID: cur.OperationID,
		}
	}

	// Newer ConfigGeneration or explicit operator restart/key_rotate supersedes prior awaiting/recovery op.
	if incomingGen > 0 && cur.PendingRebindGeneration > 0 && incomingGen > cur.PendingRebindGeneration {
		return OperationAdmission{
			Action:              AdmissionSupersedeExisting,
			ExistingOperationID: cur.OperationID,
			SupersessionReason:  fmt.Sprintf("%s for gen %d superseded %s for gen %d", incomingKind, incomingGen, cur.OperationKind, cur.PendingRebindGeneration),
		}
	}
	if incomingKind == "key_rotate" || incomingKind == "restart" || incomingKind == "start" {
		return OperationAdmission{
			Action:              AdmissionSupersedeExisting,
			ExistingOperationID: cur.OperationID,
			SupersessionReason:  fmt.Sprintf("explicit %s superseded prior %s (%s)", incomingKind, cur.OperationKind, cur.Phase),
		}
	}
	return OperationAdmission{Action: AdmissionAdmitNew}
}

// recoverInterruptedOperation is the operation-kind-aware recovery dispatcher
// invoked BEFORE generic desired-state reconciliation (OCL-R11-001). It
// ensures interrupted DesiredStarting startups, stops, removals, rebinds,
// restarts, and ordinary recoveries are recovered cleanly instead of being
// erased by DESIRED_NOT_ENABLED diagnostics.
func recoverInterruptedOperation(
	store *config.ServiceStore,
	rec config.ServiceRecord,
	k *identity.KeyPair,
	keyID string,
	relayURL string,
	ops serviceOps,
	now time.Time,
) (handled bool, rep ServiceStatusReport, err error) {
	if rec.Reconcile == nil || rec.Reconcile.Phase != config.RebindPhaseApplying {
		return false, ServiceStatusReport{}, nil
	}
	switch rec.Reconcile.OperationKind {
	case "start":
		// OCL-R11-001: Interrupted direct startup (including DesiredStarting)
		// recovers through the canonical start coordinator, preserving its
		// admitted OperationID and resuming verified incomplete startup steps.
		if rec.DesiredState == config.DesiredStarting || rec.DesiredState == config.DesiredEnabled {
			// reconcileServiceOnce already holds the per-service fence.
			out, _, serr := executeCoordinatedStartOpts(store, serviceStartRequest{Name: rec.Name}, k, keyID, relayURL, ops, true)
			return true, out.Status, serr
		}
		return false, ServiceStatusReport{}, nil

	case "stop":
		// Interrupted stop completes authoritative remote disable + local shutdown.
		stopRes := executeCoordinatedStop(store, rec, k, keyID, ops)
		rep = inspectServiceStatus(rec, k, keyID, ops)
		if !stopRes.Stopped {
			return true, rep, fmt.Errorf("interrupted stop recovery unconfirmed for %q: %s", rec.Name, stopRes.Detail)
		}
		return true, rep, nil

	case "remove":
		// Interrupted authoritative removal resumes remote delete + local cleanup.
		if _, rerr := executeCoordinatedRemoveAuthoritative(store, rec, k, keyID, ops); rerr != nil {
			return true, inspectServiceStatus(rec, k, keyID, ops), rerr
		}
		return true, ServiceStatusReport{Name: rec.Name, State: ServiceStateDisabled, Health: HealthReady}, nil

	case "forget_local":
		if rerr := executeCoordinatedForgetLocal(store, rec, ops); rerr != nil {
			return true, inspectServiceStatus(rec, k, keyID, ops), rerr
		}
		return true, ServiceStatusReport{Name: rec.Name, State: ServiceStateDisabled, Health: HealthReady}, nil

	case "rebind":
		if rec.DesiredState != config.DesiredEnabled {
			return false, ServiceStatusReport{}, nil
		}
		rep = inspectServiceStatus(rec, k, keyID, ops)
		prevGoodGen := rec.Reconcile.LastGoodGeneration
		prevGoodURL := rec.PublicURL
		if rec.Reconcile.LastVerifiedPublicURL != "" {
			prevGoodURL = rec.Reconcile.LastVerifiedPublicURL
		}
		_, rerr := executeCoordinatedRebind(store, rec.Name, rep, prevGoodGen, prevGoodURL, ops, now)
		return true, rep, rerr

	case "restart", "key_rotate":
		// OCL-R12-002/004: restart and key-rotation recovery is driven by the
		// admitted execution steps and live runtime identities, independent of
		// whether the configuration generation advanced.
		if rec.DesiredState != config.DesiredEnabled {
			return false, ServiceStatusReport{}, nil
		}
		rep = inspectServiceStatus(rec, k, keyID, ops)
		rerr := recoverInterruptedSameGenOperation(store, rec, ops, now)
		return true, rep, rerr

	case "recovery":
		if rec.DesiredState != config.DesiredEnabled {
			return false, ServiceStatusReport{}, nil
		}
		rep = inspectServiceStatus(rec, k, keyID, ops)
		layer, classification, errCode := classifyFailureLayer(rep)
		prevGoodGen := rec.Reconcile.LastGoodGeneration
		prevGoodURL := rec.PublicURL
		if rec.Reconcile.LastVerifiedPublicURL != "" {
			prevGoodURL = rec.Reconcile.LastVerifiedPublicURL
		}
		rerr := executeCoordinatedRecovery(store, rec, k, keyID, layer, classification, errCode, rep.LastFailure, rep, prevGoodGen, prevGoodURL, rec.Reconcile.Attempt, ops, now)
		return true, rep, rerr
	}
	return false, ServiceStatusReport{}, nil
}
