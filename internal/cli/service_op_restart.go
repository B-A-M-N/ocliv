package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/apperr"
	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/identity"
)

// executeCoordinatedRestart transfers direct restart execution, admission
// checks, rollback, and settlement under the canonical per-service operation
// lock with an admitted OperationID (OCL-R10-002, OCL-R10-008, OCL-R11-006).
func executeCoordinatedRestart(
	store *config.ServiceStore,
	rec config.ServiceRecord,
	k *identity.KeyPair,
	keyID string,
	relayURL string,
	ops serviceOps,
) (serviceStartOutcome, int, error) {
	var out serviceStartOutcome
	name := rec.Name
	opID, err := mintRuntimeInstanceID()
	if err != nil {
		return out, apperr.ExitInternal, fmt.Errorf("service restart: mint operation id failed: %w", err)
	}
	out.OperationID = opID

	fence := serviceFence(name)
	fence.Lock()
	defer fence.Unlock()

	var exitCode int
	var opErr error
	var awaitingRec config.ServiceRecord

	lockErr := withServiceOperationLock(rec.Profile, rec.Name, func() error {
		now := time.Now()
		fresh, fok, ferr := store.Get(name)
		if ferr != nil || !fok || fresh.DesiredState != config.DesiredEnabled {
			exitCode = apperr.ExitAuth
			opErr = fmt.Errorf("concurrent stop/disable committed during restart for %q", name)
			return nil
		}
		rec = fresh
		targetGen := rec.ConfigGeneration
		if targetGen <= 0 {
			targetGen = 1
		}

		// OCL-R11-006: Enforce canonical admission policy.
		adm := evaluateOperationAdmission(rec.Reconcile, "restart", targetGen)
		if adm.Action == AdmissionRejectConflict {
			exitCode = apperr.ExitInternal
			opErr = fmt.Errorf("service restart: %s", adm.ConflictDetail)
			return nil
		}

		if ops.provision != nil {
			if perr := ops.provision(rec, ops); perr != nil {
				exitCode = apperr.ExitInternal
				opErr = fmt.Errorf("service restart: supervisor provisioning failed: %w", perr)
				return nil
			}
		}
		checkStillEnabled := func() error {
			cur, cok, cerr := store.Get(name)
			if cerr != nil || !cok || cur.DesiredState != config.DesiredEnabled {
				return fmt.Errorf("concurrent stop/disable committed during restart for %q", name)
			}
			return nil
		}
		if err := checkStillEnabled(); err != nil {
			exitCode = apperr.ExitAuth
			opErr = err
			return nil
		}

		curPub := inspectUnit(rec.SystemdUnit, ops)
		hasManagedBackend := rec.BackendMode == config.BackendManaged && rec.BackendUnit != ""
		var curBe UnitInspection
		if hasManagedBackend {
			curBe = inspectUnit(rec.BackendUnit, ops)
		}
		prevGoodGen := int64(0)
		prevGoodURL := rec.PublicURL
		if rec.Reconcile != nil {
			prevGoodGen = rec.Reconcile.LastGoodGeneration
			if rec.Reconcile.LastVerifiedPublicURL != "" {
				prevGoodURL = rec.Reconcile.LastVerifiedPublicURL
			}
		}
		admitted, aerr := admitServiceOperationCAS(
			store, rec.Name, rec.Revision, opID, "restart", targetGen,
			curPub, curBe, hasManagedBackend, prevGoodGen, prevGoodURL, 1,
			"", fmt.Sprintf("restarting service %s (config generation %d)", rec.Name, targetGen), now,
		)
		if aerr != nil {
			exitCode = apperr.ExitInternal
			opErr = fmt.Errorf("service restart: admit operation failed: %w", aerr)
			return nil
		}
		rec = admitted
		if u, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			if r.Reconcile != nil && r.Reconcile.OperationID == opID {
				r.Reconcile.RequiresBackendRestart = hasManagedBackend
				if adm.Action == AdmissionSupersedeExisting && adm.ExistingOperationID != "" {
					r.Reconcile.SupersededOperationID = adm.ExistingOperationID
					r.Reconcile.SupersededReason = adm.SupersessionReason
				}
			}
			return nil
		}); uerr == nil {
			rec = u
		}

		if hasManagedBackend {
			if u, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
				if r.Reconcile != nil && r.Reconcile.OperationID == opID {
					r.Reconcile.BackendStep = config.StepSubmitted
				}
				return nil
			}); uerr == nil {
				rec = u
			}
			if berr := restartManagedBackendStrict(rec, ops); berr != nil {
				_, _ = store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
					if r.Reconcile != nil && r.Reconcile.OperationID == opID {
						r.Reconcile.Phase = config.RebindPhaseRecoveryNeeded
						r.Reconcile.BackendStep = config.StepUncertain
						r.Reconcile.LastErrorCode = "BACKEND_RESTART_FAILED"
						r.Reconcile.LastErrorDetail = berr.Error()
					}
					return nil
				})
				exitCode = apperr.ExitLocalTarget
				opErr = fmt.Errorf("service restart: %w", berr)
				return nil
			}
			if u, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
				if r.Reconcile != nil && r.Reconcile.OperationID == opID {
					r.Reconcile.BackendStep = config.StepVerified
				}
				return nil
			}); uerr == nil {
				rec = u
			}
			if err := checkStillEnabled(); err != nil {
				_, _ = ops.systemctl("stop", rec.BackendUnit)
				exitCode = apperr.ExitAuth
				opErr = err
				return nil
			}
		}

		if len(rec.StdioCmd) == 0 && ops.probeLoc != nil {
			target, _, lerr := localTargetFromURL(rec.LocalURL)
			if lerr != nil {
				exitCode = apperr.ExitCLIValidation
				opErr = lerr
				return nil
			}
			var perr error
			attempts := 1
			if rec.BackendMode == config.BackendManaged {
				attempts = 20
			}
			for i := 0; i < attempts; i++ {
				perr = ops.probeLoc(target, 2*time.Second)
				if perr == nil {
					break
				}
				if err := checkStillEnabled(); err != nil {
					if hasManagedBackend {
						_, _ = ops.systemctl("stop", rec.BackendUnit)
					}
					exitCode = apperr.ExitAuth
					opErr = err
					return nil
				}
				time.Sleep(250 * time.Millisecond)
			}
			if perr != nil {
				exitCode = apperr.ExitLocalTarget
				opErr = fmt.Errorf("service restart: local backend unreachable at %s: %w", target, perr)
				return nil
			}
		}

		if err := checkStillEnabled(); err != nil {
			if hasManagedBackend {
				_, _ = ops.systemctl("stop", rec.BackendUnit)
			}
			exitCode = apperr.ExitAuth
			opErr = err
			return nil
		}

		if u, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			if r.Reconcile != nil && r.Reconcile.OperationID == opID {
				r.Reconcile.PublisherStep = config.StepSubmitted
			}
			return nil
		}); uerr == nil {
			rec = u
		}
		if outStr, serr := ops.systemctl("restart", rec.SystemdUnit); serr != nil {
			_, _ = store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
				if r.Reconcile != nil && r.Reconcile.OperationID == opID {
					r.Reconcile.Phase = config.RebindPhaseRecoveryNeeded
					r.Reconcile.PublisherStep = config.StepUncertain
					r.Reconcile.LastErrorCode = "PUBLISHER_RESTART_FAILED"
					r.Reconcile.LastErrorDetail = fmt.Sprintf("%v (%s)", serr, strings.TrimSpace(outStr))
				}
				return nil
			})
			exitCode = apperr.ExitInternal
			opErr = fmt.Errorf("service restart: systemd restart %s failed: %v (%s)", rec.SystemdUnit, serr, strings.TrimSpace(outStr))
			return nil
		}
		if err := checkStillEnabled(); err != nil {
			_, _ = ops.systemctl("stop", rec.SystemdUnit)
			if hasManagedBackend {
				_, _ = ops.systemctl("stop", rec.BackendUnit)
			}
			exitCode = apperr.ExitAuth
			opErr = err
			return nil
		}

		nextRec, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			if r.Reconcile != nil && r.Reconcile.OperationID == opID {
				r.Reconcile.Phase = config.RebindPhaseAwaitingProof
				r.Reconcile.LastTransitionAt = time.Now().UTC().Format(time.RFC3339)
				r.Reconcile.LastErrorCode = "RESTART_AWAITING_PROOF"
				r.Reconcile.LastErrorDetail = fmt.Sprintf("restarted for config generation %d; awaiting runtime proof", targetGen)
			}
			return nil
		})
		if uerr != nil {
			exitCode = apperr.ExitInternal
			opErr = fmt.Errorf("service restart: persist AWAITING_PROOF failed: %w", uerr)
			return nil
		}
		awaitingRec = nextRec
		out.Record = nextRec
		return nil
	})
	if lockErr != nil {
		return out, apperr.ExitInternal, fmt.Errorf("service restart: operation lock failed: %w", lockErr)
	}
	if opErr != nil {
		return out, exitCode, opErr
	}

	var rep ServiceStatusReport
	wantGen := awaitingRec.ConfigGeneration
	if wantGen <= 0 {
		wantGen = 1
	}
	for attempt := 0; attempt < 15; attempt++ {
		rep = inspectServiceStatus(awaitingRec, k, keyID, ops)
		if rep.State == ServiceStateFaulted || rep.State == ServiceStateRevoked {
			break
		}
		if rep.State == ServiceStateServing && rep.ObservedConfigGeneration == wantGen {
			break
		}
		if rep.State == ServiceStateServing && attempt >= 1 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	out.Status = rep
	settlement, uerr := settleServiceReadinessForOpCAS(store, awaitingRec.Name, awaitingRec.Revision, opID, wantGen, rep, 0, awaitingRec.PublicURL, time.Now())
	if uerr != nil {
		return out, apperr.ExitInternal, fmt.Errorf("service %q durable settlement failed (state=%s): %w", awaitingRec.Name, rep.State, uerr)
	}
	out.Record = settlement.Record
	out.ConfigurationApplied = settlement.ConfigurationApplied
	out.CurrentRuntimeVerified = settlement.CurrentRuntimeVerified
	out.PendingVerification = settlement.PendingVerification
	if rep.State == ServiceStateServing {
		return out, apperr.ExitOK, nil
	}
	return out, apperr.ExitInternal, fmt.Errorf("service %q did not return to serving state after restart (state=%s health=%s)", awaitingRec.Name, rep.State, rep.Health)
}

// executeCoordinatedKeyRotateOwnerRebind updates a service's OwnerKeyID inside
// the canonical per-service operation lock bound to immutable ServiceID,
// OldKeyID, and NewKeyID (OCL-R11-002).
func executeCoordinatedKeyRotateOwnerRebind(
	store *config.ServiceStore,
	profile, name, expectedServiceID, oldKeyID, newKeyID string,
) error {
	return withServiceOperationLock(profile, name, func() error {
		fresh, ok, err := store.Get(name)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		if expectedServiceID != "" {
			if fresh.Identity == nil || fresh.Identity.ServiceID != expectedServiceID {
				return nil // Service was replaced by another identity.
			}
		}
		if fresh.Identity == nil || fresh.Identity.OwnerKeyID != oldKeyID {
			return nil
		}
		_, uerr := store.UpdateCAS(fresh.Name, fresh.Revision, func(r *config.ServiceRecord) error {
			if r.Identity != nil && r.Identity.OwnerKeyID == oldKeyID {
				r.Identity.OwnerKeyID = newKeyID
			}
			return nil
		})
		return uerr
	})
}

// executeCoordinatedKeyRotateRestart routes publisher reattachment during key
// rotation through the canonical lifecycle authority (OCL-R11-002). It binds
// immutable ServiceID, expected NewKeyID, expected PublicationID, and live
// DesiredEnabled under the per-service operation lock, refusing to restart a
// service that has been disabled, removed, or replaced.
func executeCoordinatedKeyRotateRestart(
	store *config.ServiceStore,
	svc config.ServiceRecord,
	expectedServiceID string,
	expectedPublicationID string,
	relayURL string,
	newKey *identity.KeyPair,
	newKeyID string,
	ops serviceOps,
) (restarted bool, err error) {
	opID, merr := mintRuntimeInstanceID()
	if merr != nil {
		return false, fmt.Errorf("key rotate restart: mint operation id failed: %w", merr)
	}
	var opErr error
	var freshForVerify config.ServiceRecord
	lockErr := withServiceOperationLock(svc.Profile, svc.Name, func() error {
		fresh, ok, gerr := store.Get(svc.Name)
		if gerr != nil {
			opErr = gerr
			return nil
		}
		if !ok || fresh.DesiredState != config.DesiredEnabled || fresh.SystemdUnit == "" {
			// Disabled or removed since rotation began: NEVER restart (OCL-R11-002).
			return nil
		}
		if expectedServiceID != "" {
			if fresh.Identity == nil || fresh.Identity.ServiceID != expectedServiceID {
				return nil // Replaced by a different service identity.
			}
		}
		if expectedPublicationID != "" && fresh.PublicationID != "" && fresh.PublicationID != expectedPublicationID {
			return nil
		}
		if fresh.Identity != nil && fresh.Identity.OwnerKeyID != "" && fresh.Identity.OwnerKeyID != newKeyID {
			opErr = fmt.Errorf("service %q owner key %q != rotated key %q", fresh.Name, fresh.Identity.OwnerKeyID, newKeyID)
			return nil
		}
		adm := evaluateOperationAdmission(fresh.Reconcile, "key_rotate", fresh.ConfigGeneration)
		if adm.Action == AdmissionRejectConflict {
			opErr = fmt.Errorf("key rotate restart blocked: %s", adm.ConflictDetail)
			return nil
		}
		now := time.Now()
		curPub := inspectUnit(fresh.SystemdUnit, ops)
		admitted, aerr := admitServiceOperationCAS(
			store, fresh.Name, fresh.Revision, opID, "key_rotate", fresh.ConfigGeneration,
			curPub, UnitInspection{}, false, 0, fresh.PublicURL, 1,
			"", fmt.Sprintf("reattaching publisher under rotated key %s", newKeyID), now,
		)
		if aerr != nil {
			opErr = aerr
			return nil
		}
		fresh = admitted
		if u, uerr := store.UpdateCAS(fresh.Name, fresh.Revision, func(r *config.ServiceRecord) error {
			if r.Reconcile != nil && r.Reconcile.OperationID == opID {
				r.Reconcile.IntendedKeyID = newKeyID
				r.Reconcile.PublisherStep = config.StepSubmitted
			}
			return nil
		}); uerr == nil {
			fresh = u
		}
		if outStr, rerr := ops.systemctl("restart", fresh.SystemdUnit); rerr != nil {
			_, _ = store.UpdateCAS(fresh.Name, fresh.Revision, func(r *config.ServiceRecord) error {
				if r.Reconcile != nil && r.Reconcile.OperationID == opID {
					r.Reconcile.Phase = config.RebindPhaseRecoveryNeeded
					r.Reconcile.PublisherStep = config.StepUncertain
					r.Reconcile.LastErrorCode = "KEY_ROTATE_RESTART_FAILED"
					r.Reconcile.LastErrorDetail = fmt.Sprintf("%v %s", rerr, strings.TrimSpace(outStr))
				}
				return nil
			})
			opErr = fmt.Errorf("restart failed: %v %s", rerr, strings.TrimSpace(outStr))
			return nil
		}
		// Recheck desired state after restart; stop immediately if disabled concurrently.
		if after, aok, _ := store.Get(fresh.Name); !aok || after.DesiredState != config.DesiredEnabled {
			_, _ = ops.systemctl("stop", fresh.SystemdUnit)
			return nil
		}
		restarted = true
		if u, uerr := store.UpdateCAS(fresh.Name, fresh.Revision, func(r *config.ServiceRecord) error {
			if r.Reconcile != nil && r.Reconcile.OperationID == opID {
				r.Reconcile.Phase = config.RebindPhaseAwaitingProof
				r.Reconcile.LastTransitionAt = time.Now().UTC().Format(time.RFC3339)
				r.Reconcile.LastErrorCode = "KEY_ROTATE_AWAITING_PROOF"
			}
			return nil
		}); uerr == nil {
			fresh = u
		}
		freshForVerify = fresh
		return nil
	})
	if lockErr != nil {
		return false, fmt.Errorf("operation lock failed: %w", lockErr)
	}
	if opErr != nil {
		return false, opErr
	}
	if !restarted {
		return false, nil
	}
	if verr := verifyRotatedPublisher(relayURL, newKey, newKeyID, freshForVerify, ops); verr != nil {
		return true, fmt.Errorf("post-rotation verification failed: %w", verr)
	}
	return true, nil
}

// recoverInterruptedSameGenOperation resolves an interrupted restart or
// key_rotate operation (OCL-R12-002, OCL-R12-004, OCL-R13-010, OCL-R13-011)
// from its persisted execution steps and live runtime identities under the
// per-service operation lock, preserving the original OperationID:
//   - All required steps progressed (or pending systemd job) -> AWAITING_PROOF
//   - Managed restart with backend already replaced and publisher proven
//     unexecuted -> resume ONLY the remaining publisher restart step
//   - Full affirmative nonexecution (snapshot matches live, no step submitted)
//     -> resume the original admitted operation (never substituting a generic
//     healthy-runtime check on the old runtime)
//   - Anything else -> RECOVERY_NEEDED/INSPECT_ONLY
//
// unitExecutionState separates pre-execution, in-flight transition,
// unverified execution, verified readiness, and uncertain outcomes for
// interrupted lifecycle operations (OCL-R14-010, OCL-R14-011).
type unitExecutionState string

const (
	unitExecNotExecuted        unitExecutionState = "NOT_EXECUTED"
	unitExecInProgress         unitExecutionState = "IN_PROGRESS"
	unitExecExecutedUnverified unitExecutionState = "EXECUTED_UNVERIFIED"
	unitExecVerifiedReady      unitExecutionState = "VERIFIED_READY"
	unitExecUncertain          unitExecutionState = "UNCERTAIN"
)

// classifyUnitExecutionState classifies one systemd unit's execution state
// against the persisted operation step and pre-execution snapshot.
//
// Invariants:
//   - Pending systemd transitions (activating/reloading/deactivating/active job)
//     ALWAYS classify as IN_PROGRESS, never VERIFIED_READY (OCL-R14-010).
//   - NOT_EXECUTED requires an affirmative eligible step state (StepPending or
//     explicit legacy "") combined with verified snapshot continuity and absence
//     of pending transitions; StepUncertain and StepSubmitted are NEVER eligible
//     for reexecution (OCL-R14-011).
func classifyUnitExecutionState(cur UnitInspection, step config.ExecutionStepState, prevPID int, prevInv string) unitExecutionState {
	if cur.HasPendingTransition() {
		return unitExecInProgress
	}
	if step == config.StepVerified {
		if cur.ActiveState == "active" {
			return unitExecVerifiedReady
		}
		return unitExecUncertain
	}
	if unitChangedFromSnapshot(cur, prevPID, prevInv) {
		if cur.HasVerifiedIdentity() {
			return unitExecVerifiedReady
		}
		return unitExecExecutedUnverified
	}
	if (step == config.StepPending || step == "") && unitMatchesSnapshot(cur, prevPID, prevInv) {
		return unitExecNotExecuted
	}
	return unitExecUncertain
}

func recoverInterruptedSameGenOperation(store *config.ServiceStore, rec config.ServiceRecord, ops serviceOps, now time.Time) error {
	var recErr error
	lockErr := withServiceOperationLock(rec.Profile, rec.Name, func() error {
		fresh, ok, err := store.Get(rec.Name)
		if err != nil {
			recErr = err
			return nil
		}
		if !ok || fresh.Reconcile == nil || fresh.Reconcile.Phase != config.RebindPhaseApplying || fresh.DesiredState != config.DesiredEnabled {
			return nil
		}
		rc := fresh.Reconcile
		curPub := inspectUnit(fresh.SystemdUnit, ops)
		hasBE := rc.OperationKind == "restart" && fresh.BackendMode == config.BackendManaged && fresh.BackendUnit != ""
		var curBe UnitInspection
		if hasBE {
			curBe = inspectUnit(fresh.BackendUnit, ops)
		}

		pubState := classifyUnitExecutionState(curPub, rc.PublisherStep, rc.PreviousPublisherPID, rc.PreviousPublisherInvocationID)
		beState := unitExecVerifiedReady
		if hasBE {
			beState = classifyUnitExecutionState(curBe, rc.BackendStep, rc.PreviousBackendPID, rc.PreviousBackendInvocationID)
		}

		pubProgressed := pubState == unitExecVerifiedReady || pubState == unitExecExecutedUnverified || pubState == unitExecInProgress
		beProgressed := beState == unitExecVerifiedReady || beState == unitExecExecutedUnverified || beState == unitExecInProgress

		nextRetry := now.Add(reconcileBackoff(rc.Attempt, now.UnixNano()))

		// Case 1: All required runtime steps for this operation have progressed.
		if pubProgressed && beProgressed {
			_, uerr := store.UpdateCAS(fresh.Name, fresh.Revision, func(r *config.ServiceRecord) error {
				if r.Reconcile == nil || r.Reconcile.OperationID != rc.OperationID {
					return fmt.Errorf("operation %s ownership lost during interrupted recovery", rc.OperationID)
				}
				r.Reconcile.Phase = config.RebindPhaseAwaitingProof
				r.Reconcile.Disposition = ""
				r.Reconcile.LastTransitionAt = now.UTC().Format(time.RFC3339)
				r.Reconcile.NextRetryAt = nextRetry.UTC().Format(time.RFC3339)
				r.Reconcile.ProofDeadline = now.Add(defaultOperationProofTimeout).UTC().Format(time.RFC3339)
				r.Reconcile.LastErrorCode = "RECOVERED_AWAITING_PROOF"
				r.Reconcile.LastErrorDetail = "interrupted " + rc.OperationKind + " shows complete runtime progress; awaiting proof"
				return nil
			})
			recErr = uerr
			return nil
		}

		// Case 1b (OCL-R14-010): Managed backend is still IN_PROGRESS while
		// publisher is NOT_EXECUTED. Never treat a pending backend transition
		// as completed/ready execution; defer resuming the publisher until the
		// backend reaches VERIFIED_READY.
		if hasBE && beState == unitExecInProgress && pubState == unitExecNotExecuted {
			_, uerr := store.UpdateCAS(fresh.Name, fresh.Revision, func(r *config.ServiceRecord) error {
				if r.Reconcile == nil || r.Reconcile.OperationID != rc.OperationID {
					return fmt.Errorf("operation %s ownership lost during interrupted recovery", rc.OperationID)
				}
				r.Reconcile.LastTransitionAt = now.UTC().Format(time.RFC3339)
				r.Reconcile.NextRetryAt = nextRetry.UTC().Format(time.RFC3339)
				r.Reconcile.LastErrorCode = "BACKEND_TRANSITION_IN_PROGRESS"
				r.Reconcile.LastErrorDetail = "managed backend transition is still in progress; deferring publisher resume until backend is ready"
				return nil
			})
			recErr = uerr
			return nil
		}

		// Case 2 (OCL-R13-010, OCL-R13-011, OCL-R14-010, OCL-R14-011):
		// Proven nonexecution (full, or publisher-only AFTER backend is
		// VERIFIED_READY) resumes the original admitted operation rather than
		// deferring to a healthy-runtime check on the unreplaced old runtime.
		canResumeFull := pubState == unitExecNotExecuted && (!hasBE || beState == unitExecNotExecuted)
		canResumePublisherOnly := hasBE && beState == unitExecVerifiedReady && pubState == unitExecNotExecuted
		if canResumeFull || canResumePublisherOnly {
			opID := rc.OperationID
			if hasBE && !canResumePublisherOnly {
				if u, uerr := store.UpdateCAS(fresh.Name, fresh.Revision, func(r *config.ServiceRecord) error {
					if r.Reconcile == nil || r.Reconcile.OperationID != opID {
						return fmt.Errorf("operation %s ownership lost", opID)
					}
					r.Reconcile.BackendStep = config.StepSubmitted
					r.Reconcile.LastTransitionAt = now.UTC().Format(time.RFC3339)
					return nil
				}); uerr != nil {
					recErr = uerr
					return nil
				} else {
					fresh = u
				}
				if berr := restartManagedBackendStrict(fresh, ops); berr != nil {
					_, _ = store.UpdateCAS(fresh.Name, fresh.Revision, func(r *config.ServiceRecord) error {
						if r.Reconcile != nil && r.Reconcile.OperationID == opID {
							r.Reconcile.Phase = config.RebindPhaseRecoveryNeeded
							r.Reconcile.Disposition = config.RecoveryInspectOnly
							r.Reconcile.BackendStep = config.StepUncertain
							r.Reconcile.NextRetryAt = nextRetry.UTC().Format(time.RFC3339)
							r.Reconcile.LastErrorCode = "RESUMED_BACKEND_RESTART_FAILED"
							r.Reconcile.LastErrorDetail = berr.Error()
						}
						return nil
					})
					recErr = berr
					return nil
				}
				if u, uerr := store.UpdateCAS(fresh.Name, fresh.Revision, func(r *config.ServiceRecord) error {
					if r.Reconcile != nil && r.Reconcile.OperationID == opID {
						r.Reconcile.BackendStep = config.StepVerified
					}
					return nil
				}); uerr == nil {
					fresh = u
				}
			}

			if u, uerr := store.UpdateCAS(fresh.Name, fresh.Revision, func(r *config.ServiceRecord) error {
				if r.Reconcile == nil || r.Reconcile.OperationID != opID {
					return fmt.Errorf("operation %s ownership lost", opID)
				}
				r.Reconcile.PublisherStep = config.StepSubmitted
				r.Reconcile.LastTransitionAt = now.UTC().Format(time.RFC3339)
				return nil
			}); uerr != nil {
				recErr = uerr
				return nil
			} else {
				fresh = u
			}

			if outStr, rerr := ops.systemctl("restart", fresh.SystemdUnit); rerr != nil {
				_, _ = store.UpdateCAS(fresh.Name, fresh.Revision, func(r *config.ServiceRecord) error {
					if r.Reconcile != nil && r.Reconcile.OperationID == opID {
						r.Reconcile.Phase = config.RebindPhaseRecoveryNeeded
						r.Reconcile.Disposition = config.RecoveryInspectOnly
						r.Reconcile.PublisherStep = config.StepUncertain
						r.Reconcile.NextRetryAt = nextRetry.UTC().Format(time.RFC3339)
						r.Reconcile.LastErrorCode = "RESUMED_PUBLISHER_RESTART_FAILED"
						r.Reconcile.LastErrorDetail = fmt.Sprintf("%v %s", rerr, strings.TrimSpace(outStr))
					}
					return nil
				})
				recErr = fmt.Errorf("resumed %s restart failed: %v %s", rc.OperationKind, rerr, strings.TrimSpace(outStr))
				return nil
			}

			_, uerr := store.UpdateCAS(fresh.Name, fresh.Revision, func(r *config.ServiceRecord) error {
				if r.Reconcile == nil || r.Reconcile.OperationID != opID {
					return fmt.Errorf("operation %s ownership lost", opID)
				}
				r.Reconcile.Phase = config.RebindPhaseAwaitingProof
				r.Reconcile.Disposition = ""
				r.Reconcile.PublisherStep = config.StepSubmitted
				r.Reconcile.LastTransitionAt = now.UTC().Format(time.RFC3339)
				r.Reconcile.NextRetryAt = nextRetry.UTC().Format(time.RFC3339)
				r.Reconcile.ProofDeadline = now.Add(defaultOperationProofTimeout).UTC().Format(time.RFC3339)
				r.Reconcile.LastErrorCode = "RECOVERED_RESUMED_AWAITING_PROOF"
				r.Reconcile.LastErrorDetail = "resumed proven-unexecuted " + rc.OperationKind + "; awaiting new runtime proof"
				return nil
			})
			recErr = uerr
			return nil
		}

		// Case 3: Uncertain execution (e.g. step already submitted or snapshot incomplete).
		_, uerr := store.UpdateCAS(fresh.Name, fresh.Revision, func(r *config.ServiceRecord) error {
			if r.Reconcile == nil || r.Reconcile.OperationID != rc.OperationID {
				return fmt.Errorf("operation %s ownership lost during interrupted recovery", rc.OperationID)
			}
			r.Reconcile.Phase = config.RebindPhaseRecoveryNeeded
			r.Reconcile.Disposition = config.RecoveryInspectOnly
			r.Reconcile.LastTransitionAt = now.UTC().Format(time.RFC3339)
			r.Reconcile.NextRetryAt = nextRetry.UTC().Format(time.RFC3339)
			r.Reconcile.LastErrorCode = "APPLYING_OUTCOME_UNCERTAIN"
			r.Reconcile.LastErrorDetail = "interrupted " + rc.OperationKind + " cannot prove nonexecution; inspect-only"
			return nil
		})
		recErr = uerr
		return nil
	})
	if lockErr != nil {
		return lockErr
	}
	return recErr
}
