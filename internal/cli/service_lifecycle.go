package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/config"
)

// SettlementOutcome separates transport serving state, historical configuration
// application, and independent current-runtime verification (OCL-R6-005,
// OCL-R10-006).
type SettlementOutcome struct {
	OperationID            string
	TransportServing       bool
	ConfigurationApplied   bool
	CurrentRuntimeVerified bool
	PendingVerification    bool
	Superseded             bool
	AppliedGeneration      int64
	ObservedGeneration     int64
	Record                 config.ServiceRecord
}

// restartManagedBackendStrict restarts a managed backend unit and returns a
// classified error on failure instead of silently discarding systemctl output
// (OCL-R4-003).
func restartManagedBackendStrict(rec config.ServiceRecord, ops serviceOps) error {
	if rec.BackendMode != config.BackendManaged || rec.BackendUnit == "" {
		return nil
	}
	if outStr, err := ops.systemctl("restart", rec.BackendUnit); err != nil {
		return fmt.Errorf("managed backend restart %s failed: %w (%s)", rec.BackendUnit, err, outStr)
	}
	return nil
}

// recordServiceObservationCAS records non-mutating runtime health observations
// (discovered publication/lease IDs, public URL, state generation) without
// appropriating or settling any active lifecycle operation and without
// advancing AppliedConfigGeneration (OCL-R10-002).
func recordServiceObservationCAS(
	store *config.ServiceStore,
	name string,
	expectedRev int64,
	rep ServiceStatusReport,
) (config.ServiceRecord, error) {
	if expectedRev == 0 {
		return config.ServiceRecord{}, fmt.Errorf("recordServiceObservationCAS requires non-zero expected revision for %q", name)
	}
	return store.UpdateCAS(name, expectedRev, func(r *config.ServiceRecord) error {
		if rep.PublicationID != "" {
			r.PublicationID = rep.PublicationID
			if r.Identity != nil {
				r.Identity.PublicationID = rep.PublicationID
			}
		}
		if rep.LeaseID != "" {
			r.LeaseID = rep.LeaseID
		}
		if rep.PublicURL != "" {
			r.PublicURL = rep.PublicURL
		}
		if rep.StateGeneration > 0 {
			r.StateGeneration = rep.StateGeneration
		}
		return nil
	})
}

// admitServiceOperationCAS durably admits a lifecycle operation BEFORE any
// external side effect runs, persisting its OperationID, OperationKind,
// pre-execution runtime identity snapshots, and initial execution steps
// (OCL-R10-002, OCL-R10-003, OCL-R10-004, OCL-R10-008, OCL-R10-010).
func admitServiceOperationCAS(
	store *config.ServiceStore,
	name string,
	expectedRev int64,
	opID string,
	opKind string,
	targetGen int64,
	curPub UnitInspection,
	curBe UnitInspection,
	hasManagedBackend bool,
	prevGoodGen int64,
	prevGoodURL string,
	attempt uint32,
	lastConfirmedStage string,
	detail string,
	now time.Time,
) (config.ServiceRecord, error) {
	if expectedRev == 0 {
		return config.ServiceRecord{}, fmt.Errorf("admitServiceOperationCAS requires non-zero expected revision for %q", name)
	}
	if opID == "" {
		return config.ServiceRecord{}, fmt.Errorf("admitServiceOperationCAS requires non-empty operation id for %q", name)
	}
	const defaultProofTimeout = 5 * time.Minute
	backendStep := config.StepNotRequired
	if hasManagedBackend {
		backendStep = config.StepPending
	}
	return store.UpdateCAS(name, expectedRev, func(r *config.ServiceRecord) error {
		if targetGen <= 0 {
			targetGen = r.ConfigGeneration
			if targetGen <= 0 {
				targetGen = 1
			}
		}
		r.Reconcile = &config.ReconcileStatus{
			OperationID:                   opID,
			OperationKind:                 opKind,
			Phase:                         config.RebindPhaseApplying,
			Disposition:                   "",
			BackendStep:                   backendStep,
			PublisherStep:                 config.StepPending,
			ObservedGeneration:            r.StateGeneration,
			LastGoodGeneration:            prevGoodGen,
			PendingRebindGeneration:       targetGen,
			PreviousPublisherPID:          curPub.MainPID,
			PreviousPublisherInvocationID: curPub.InvocationID,
			PreviousPublisherJob:          curPub.ActiveJob,
			PreviousBackendPID:            curBe.MainPID,
			PreviousBackendInvocationID:   curBe.InvocationID,
			PreviousBackendJob:            curBe.ActiveJob,
			ExecutionStartedAt:            now.UTC().Format(time.RFC3339),
			ProofDeadline:                 now.Add(defaultProofTimeout).UTC().Format(time.RFC3339),
			Attempt:                       attempt,
			LastTransitionAt:              now.UTC().Format(time.RFC3339),
			FailureLayer:                  opKind,
			ErrorClassification:           "transient",
			LastErrorCode:                 "OPERATION_APPLYING",
			LastErrorDetail:               detail,
			LastConfirmedStage:            lastConfirmedStage,
			LastVerifiedPublicURL:         prevGoodURL,
			Terminal:                      false,
		}
		return nil
	})
}

// settleServiceReadinessCAS settles readiness when no active operation owns
// the service record (e.g. steady-state reconciliation with no admitted op).
// Active owned operations MUST be settled via settleServiceReadinessForOpCAS
// with the admitted OperationID (OCL-R10-002).
func settleServiceReadinessCAS(
	store *config.ServiceStore,
	name string,
	expectedRev int64,
	targetGen int64,
	rep ServiceStatusReport,
	prevGoodGen int64,
	prevGoodURL string,
	now time.Time,
) (SettlementOutcome, error) {
	return settleServiceReadinessForOpCAS(store, name, expectedRev, "", targetGen, rep, prevGoodGen, prevGoodURL, now)
}

// operationSettlementEvidenceSatisfied enforces affirmative operation-specific
// proof requirements before settling an admitted operation to VERIFIED
// (OCL-R14-012, OCL-R15-011, OCL-R15-012):
//   - Restart: requires affirmative observed replacement of the publisher
//     runtime (and managed backend runtime when required by the operation);
//     missing current runtime identity leaves the operation pending.
//   - Key rotation: requires affirmative ObservedKeyID matching the immutable
//     IntendedKeyID persisted on the admitted operation (or OwnerKeyID), plus
//     affirmative publisher replacement when a pre-rotation identity existed.
func operationSettlementEvidenceSatisfied(r *config.ServiceRecord, rep ServiceStatusReport) (bool, string) {
	if r == nil || r.Reconcile == nil {
		return true, ""
	}
	rc := r.Reconcile
	switch rc.OperationKind {
	case "restart":
		if rc.PreviousPublisherInvocationID != "" {
			if rep.PublisherInvocationID == "" {
				return false, "missing current publisher invocation_id to prove restart replacement"
			}
			if rep.PublisherInvocationID == rc.PreviousPublisherInvocationID {
				return false, "publisher runtime still matches pre-restart invocation_id"
			}
		} else if rc.PreviousPublisherPID > 0 {
			if rep.PublisherPID <= 0 {
				return false, "missing current publisher PID to prove restart replacement"
			}
			if rep.PublisherPID == rc.PreviousPublisherPID {
				return false, "publisher runtime still matches pre-restart PID"
			}
		} else if r.SystemdUnit != "" {
			return false, "restart operation missing pre-execution publisher baseline identity; cannot prove replacement"
		}
		if rc.RequiresBackendRestart || (r.BackendMode == config.BackendManaged && r.BackendUnit != "") {
			if rep.BackendUnitState != "active" {
				return false, fmt.Sprintf("managed backend unit is %q, require active", rep.BackendUnitState)
			}
			if rc.PreviousBackendInvocationID != "" {
				if rep.BackendInvocationID == "" {
					return false, "missing current managed backend invocation_id to prove restart replacement"
				}
				if rep.BackendInvocationID == rc.PreviousBackendInvocationID {
					return false, "managed backend runtime still matches pre-restart invocation_id"
				}
			} else if rc.PreviousBackendPID > 0 {
				if rep.BackendPID <= 0 {
					return false, "missing current managed backend PID to prove restart replacement"
				}
				if rep.BackendPID == rc.PreviousBackendPID {
					return false, "managed backend runtime still matches pre-restart PID"
				}
			}
		}
	case "key_rotate":
		if rc.PreviousPublisherInvocationID != "" {
			if rep.PublisherInvocationID == "" {
				return false, "missing current publisher invocation_id to prove key rotation restart"
			}
			if rep.PublisherInvocationID == rc.PreviousPublisherInvocationID {
				return false, "publisher runtime still matches pre-rotation invocation_id"
			}
		}
		intendedKey := strings.TrimSpace(rc.IntendedKeyID)
		if intendedKey == "" && r.Identity != nil {
			intendedKey = strings.TrimSpace(r.Identity.OwnerKeyID)
		}
		if intendedKey == "" {
			return false, "key_rotate operation missing intended key identity"
		}
		// OCL-R19-007: Unconditionally require canonical confirmed attachment
		// evidence (AttachmentVerified + AuthenticatedKeyID + AttachedSessionID
		// + positive SessionGeneration); never fall back to ObservedKeyID.
		if !rep.AttachmentVerified {
			return false, fmt.Sprintf("confirmed runtime attachment required for key_rotate (expected %q)", intendedKey)
		}
		if strings.TrimSpace(rep.AuthenticatedKeyID) != intendedKey {
			return false, fmt.Sprintf("runtime attached under key %q instead of intended rotated key %q", rep.AuthenticatedKeyID, intendedKey)
		}
		if strings.TrimSpace(rep.AttachedSessionID) == "" {
			return false, fmt.Sprintf("missing authenticated session identity for key_rotate (expected %q)", intendedKey)
		}
		if rep.SessionGeneration == 0 {
			return false, fmt.Sprintf("missing positive session generation for key_rotate (expected %q)", intendedKey)
		}
	}
	return true, ""
}

// settleServiceReadinessForOpCAS enforces both revision CAS and strict
// OperationID ownership (OCL-R8-006, OCL-R9-003, OCL-R10-002, OCL-R10-006) so
// a stale or non-owning caller can never settle or overwrite an active
// admitted operation, and historical AppliedConfigGeneration can never
// substitute for CurrentRuntimeVerified.
func settleServiceReadinessForOpCAS(
	store *config.ServiceStore,
	name string,
	expectedRev int64,
	expectedOpID string,
	targetGen int64,
	rep ServiceStatusReport,
	prevGoodGen int64,
	prevGoodURL string,
	now time.Time,
) (SettlementOutcome, error) {
	var outcome SettlementOutcome
	if expectedRev == 0 {
		return outcome, fmt.Errorf("settleServiceReadinessCAS requires non-zero expected revision for %q", name)
	}
	goodGen := rep.StateGeneration
	if goodGen == 0 {
		goodGen = prevGoodGen
	}
	goodURL := rep.PublicURL
	if goodURL == "" {
		goodURL = prevGoodURL
	}
	updated, err := store.UpdateCAS(name, expectedRev, func(r *config.ServiceRecord) error {
		// OCL-R9-003 / OCL-R10-002: Strict operation ownership check (no optional bypasses).
		// - If caller claims expectedOpID, record MUST currently hold that exact OperationID.
		// - If caller has NO expectedOpID, it MUST NOT overwrite an active APPLYING,
		//   AWAITING_PROOF, or INSPECT_ONLY evidence-recovery operation.
		curOpID := ""
		var curPhase config.RebindPhase
		var curDisp config.RecoveryDisposition
		if r.Reconcile != nil {
			curOpID = r.Reconcile.OperationID
			curPhase = r.Reconcile.Phase
			curDisp = r.Reconcile.Disposition
		}
		if expectedOpID != "" && curOpID != expectedOpID {
			return fmt.Errorf("operation ownership mismatch on %q (expected %q, current %q)", name, expectedOpID, curOpID)
		}
		activeOwnedOp := curOpID != "" && (curPhase == config.RebindPhaseApplying ||
			curPhase == config.RebindPhaseAwaitingProof ||
			(curPhase == config.RebindPhaseRecoveryNeeded && curDisp == config.RecoveryInspectOnly))
		if expectedOpID == "" && activeOwnedOp {
			return fmt.Errorf("cannot settle %q without operation ownership while operation %q is in phase %s", name, curOpID, curPhase)
		}
		completedOpID := curOpID
		if expectedOpID != "" {
			completedOpID = expectedOpID
		}
		outcome.OperationID = completedOpID
		outcome.ObservedGeneration = rep.ObservedConfigGeneration
		if rep.PublicationID != "" {
			r.PublicationID = rep.PublicationID
			if r.Identity != nil {
				r.Identity.PublicationID = rep.PublicationID
			}
		}
		if rep.LeaseID != "" {
			r.LeaseID = rep.LeaseID
		}
		if rep.PublicURL != "" {
			r.PublicURL = rep.PublicURL
		}
		if rep.StateGeneration > 0 {
			r.StateGeneration = rep.StateGeneration
		}
		if rep.State == ServiceStateServing {
			outcome.TransportServing = true
			if r.ConfigGeneration <= 0 {
				r.ConfigGeneration = 1
				if targetGen <= 0 {
					targetGen = 1
				}
			}
			// OCL-R5-001 / OCL-R6-001 / OCL-R10-006: Strictly separate
			// historical AppliedConfigGeneration from CurrentRuntimeVerified.
			// Historical application NEVER certifies the current runtime, never
			// advances Phase to VERIFIED, never updates LastVerifiedAt, and
			// never clears unresolved verification failures.
			needsAdvance := targetGen > r.AppliedConfigGeneration
			runtimeGenMatches := rep.ObservedConfigGeneration > 0 && rep.ObservedConfigGeneration == targetGen
			opEvidenceOK, opEvidenceReason := operationSettlementEvidenceSatisfied(r, rep)
			outcome.CurrentRuntimeVerified = runtimeGenMatches && opEvidenceOK
			if r.ConfigGeneration == targetGen && runtimeGenMatches && opEvidenceOK {
				if needsAdvance {
					r.AppliedConfigGeneration = targetGen
				}
				outcome.AppliedGeneration = r.AppliedConfigGeneration
				outcome.ConfigurationApplied = true
				outcome.PendingVerification = false
				outcome.Superseded = false
				var prevOpKind, prevSupID, prevSupReason string
				var prevPubPID, prevBePID int
				var prevPubInv, prevBeInv string
				if r.Reconcile != nil {
					prevOpKind = r.Reconcile.OperationKind
					prevSupID = r.Reconcile.SupersededOperationID
					prevSupReason = r.Reconcile.SupersededReason
					prevPubPID = r.Reconcile.PreviousPublisherPID
					prevPubInv = r.Reconcile.PreviousPublisherInvocationID
					prevBePID = r.Reconcile.PreviousBackendPID
					prevBeInv = r.Reconcile.PreviousBackendInvocationID
				}
				r.LastVerifiedAt = now.UTC().Format(time.RFC3339Nano)
				r.LastFailure = ""
				r.Reconcile = &config.ReconcileStatus{
					OperationID:                   completedOpID,
					OperationKind:                 prevOpKind,
					SupersededOperationID:         prevSupID,
					SupersededReason:              prevSupReason,
					Phase:                         config.RebindPhaseVerified,
					Disposition:                   "",
					BackendStep:                   config.StepVerified,
					PublisherStep:                 config.StepVerified,
					PreviousPublisherPID:          prevPubPID,
					PreviousPublisherInvocationID: prevPubInv,
					PreviousBackendPID:            prevBePID,
					PreviousBackendInvocationID:   prevBeInv,
					ObservedGeneration:            rep.StateGeneration,
					LastGoodGeneration:            goodGen,
					Attempt:                       0,
					LastTransitionAt:              now.UTC().Format(time.RFC3339),
					LastConfirmedStage:            "SERVING",
					LastVerifiedPublicURL:         goodURL,
					Terminal:                      false,
				}
			} else if !needsAdvance && r.ConfigGeneration == targetGen {
				// Historically applied generation, but CURRENT runtime evidence
				// is absent or mismatched (OCL-R10-006). Keep ConfigurationApplied
				// historically true while explicitly reporting CurrentRuntimeVerified=false
				// and PendingVerification=true, WITHOUT marking Phase=VERIFIED or
				// bumping LastVerifiedAt or clearing LastFailure.
				var prevOpKind string
				var prevAttempt uint32
				var prevNextRetry, prevProofDeadline string
				var prevBeStep, prevPubStep config.ExecutionStepState
				if r.Reconcile != nil {
					prevOpKind = r.Reconcile.OperationKind
					prevAttempt = r.Reconcile.Attempt
					prevNextRetry = r.Reconcile.NextRetryAt
					prevProofDeadline = r.Reconcile.ProofDeadline
					prevBeStep = r.Reconcile.BackendStep
					prevPubStep = r.Reconcile.PublisherStep
				}
				outcome.AppliedGeneration = r.AppliedConfigGeneration
				outcome.ConfigurationApplied = true
				outcome.CurrentRuntimeVerified = false
				outcome.PendingVerification = true
				outcome.Superseded = false
				nextPhase := config.RebindPhaseRecoveryNeeded
				nextDisp := config.RecoveryInspectOnly
				errCode := "CURRENT_RUNTIME_UNVERIFIED"
				if curPhase == config.RebindPhaseAwaitingProof {
					nextPhase = config.RebindPhaseAwaitingProof
					nextDisp = ""
					errCode = "CONFIG_GENERATION_UNVERIFIED"
				}
				errDetail := formatRuntimeGenMismatch(rep.ObservedConfigGeneration, targetGen)
				if !opEvidenceOK {
					errCode = "OPERATION_EVIDENCE_PENDING"
					errDetail = opEvidenceReason
				}
				r.Reconcile = &config.ReconcileStatus{
					OperationID:             completedOpID,
					OperationKind:           prevOpKind,
					Phase:                   nextPhase,
					Disposition:             nextDisp,
					BackendStep:             prevBeStep,
					PublisherStep:           prevPubStep,
					ObservedGeneration:      rep.StateGeneration,
					LastGoodGeneration:      goodGen,
					PendingRebindGeneration: targetGen,
					ProofDeadline:           prevProofDeadline,
					Attempt:                 prevAttempt,
					NextRetryAt:             prevNextRetry,
					LastTransitionAt:        now.UTC().Format(time.RFC3339),
					FailureLayer:            "runtime_evidence",
					ErrorClassification:     "transient",
					LastErrorCode:           errCode,
					LastErrorDetail:         errDetail,
					LastConfirmedStage:      "SERVING_UNVERIFIED_RUNTIME",
					LastVerifiedPublicURL:   goodURL,
					Terminal:                false,
				}
			} else {
				// OCL-R5-002 / OCL-R6-004 / OCL-R10-001: Separate transport
				// availability from verified config application. Preserve
				// OperationID, Attempt, PendingRebindGeneration, ProofDeadline,
				// Disposition (if already INSPECT_ONLY), and NextRetryAt.
				var prevOpID, prevOpKind string
				var prevAttempt uint32
				var prevNextRetry string
				var prevProofDeadline string
				var pendingGen int64
				var prevBeStep, prevPubStep config.ExecutionStepState
				var prevErrCode string
				if r.Reconcile != nil {
					prevOpID = r.Reconcile.OperationID
					prevOpKind = r.Reconcile.OperationKind
					prevAttempt = r.Reconcile.Attempt
					prevNextRetry = r.Reconcile.NextRetryAt
					prevProofDeadline = r.Reconcile.ProofDeadline
					pendingGen = r.Reconcile.PendingRebindGeneration
					prevBeStep = r.Reconcile.BackendStep
					prevPubStep = r.Reconcile.PublisherStep
					prevErrCode = r.Reconcile.LastErrorCode
				}
				if pendingGen == 0 {
					pendingGen = targetGen
				}
				outcome.AppliedGeneration = r.AppliedConfigGeneration
				outcome.ConfigurationApplied = false
				outcome.CurrentRuntimeVerified = false
				outcome.PendingVerification = true
				outcome.Superseded = r.ConfigGeneration != targetGen
				nextPhase := config.RebindPhaseAwaitingProof
				nextDisp := config.RecoveryDisposition("")
				errCode := "CONFIG_GENERATION_UNVERIFIED"
				if curPhase == config.RebindPhaseRecoveryNeeded && (curDisp == config.RecoveryInspectOnly || prevErrCode == "PROOF_DEADLINE_EXPIRED") {
					nextPhase = config.RebindPhaseRecoveryNeeded
					nextDisp = config.RecoveryInspectOnly
					if prevErrCode != "" {
						errCode = prevErrCode
					}
				}
				r.Reconcile = &config.ReconcileStatus{
					OperationID:             prevOpID,
					OperationKind:           prevOpKind,
					Phase:                   nextPhase,
					Disposition:             nextDisp,
					BackendStep:             prevBeStep,
					PublisherStep:           prevPubStep,
					ObservedGeneration:      rep.StateGeneration,
					LastGoodGeneration:      goodGen,
					PendingRebindGeneration: pendingGen,
					ProofDeadline:           prevProofDeadline,
					Attempt:                 prevAttempt,
					NextRetryAt:             prevNextRetry,
					LastTransitionAt:        now.UTC().Format(time.RFC3339),
					FailureLayer:            "config_rebind",
					ErrorClassification:     "transient",
					LastErrorCode:           errCode,
					LastErrorDetail:         formatRuntimeGenMismatch(rep.ObservedConfigGeneration, targetGen),
					LastConfirmedStage:      "SERVING_UNVERIFIED_CONFIG",
					LastVerifiedPublicURL:   goodURL,
					Terminal:                false,
				}
			}
		}
		return nil
	})
	if err != nil {
		return outcome, err
	}
	outcome.Record = updated
	return outcome, nil
}
