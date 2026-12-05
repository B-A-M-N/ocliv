package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/identity"
)

// executeCoordinatedRebind is the canonical cross-process coordinated config
// rebind executor (OCL-R7-001..003, OCL-R10-001, OCL-R10-003, OCL-R10-004):
//  1. Mints a durable OperationID (fails closed before side effects).
//  2. Acquires per-service cross-process flock.
//  3. Reloads authoritative ServiceRecord and re-evaluates phase & disposition
//     under the lock so two competing processes never issue duplicate restarts
//     and expired proof deadlines (INSPECT_ONLY) never loop restarts.
//  4. On interrupted APPLYING recovery, enforces an affirmative nonexecution
//     predicate and supports resuming ONLY the publisher step when the managed
//     backend already restarted (OCL-R10-004).
//  5. Persists RebindPhaseApplying + step transitions BEFORE each side effect.
//  6. Persists RebindPhaseAwaitingProof or RebindPhaseRecoveryNeeded BEFORE
//     releasing the operation lock.
func executeCoordinatedRebind(
	store *config.ServiceStore,
	name string,
	rep ServiceStatusReport,
	prevGoodGen int64,
	prevGoodURL string,
	ops serviceOps,
	now time.Time,
) (bool, error) {
	opID, err := mintRuntimeInstanceID()
	if err != nil {
		return false, fmt.Errorf("config rebind: mint operation id failed: %w", err)
	}
	rec0, ok0, err0 := store.Get(name)
	if err0 != nil {
		return false, fmt.Errorf("config rebind: load service %q: %w", name, err0)
	}
	if !ok0 {
		return false, nil
	}
	var executed bool
	var rebindErr error
	lockErr := withServiceOperationLock(rec0.Profile, rec0.Name, func() error {
		freshRec, fok, ferr := store.Get(name)
		if ferr != nil {
			rebindErr = fmt.Errorf("config rebind: reload service %q: %w", name, ferr)
			return nil
		}
		if !fok || freshRec.DesiredState != config.DesiredEnabled {
			return nil
		}
		// OCL-R8-005: Re-check retry backoff under the lock so two competing
		// reconcilers observing the same failure do not both execute recovery.
		if freshRec.Reconcile != nil && freshRec.Reconcile.NextRetryAt != "" {
			if nextAt, perr := time.Parse(time.RFC3339, freshRec.Reconcile.NextRetryAt); perr == nil && now.Before(nextAt) {
				return nil
			}
		}
		if freshRec.ConfigGeneration <= freshRec.AppliedConfigGeneration {
			return nil
		}

		curPub := inspectUnit(freshRec.SystemdUnit, ops)
		var curBe UnitInspection
		hasManagedBackend := freshRec.BackendMode == config.BackendManaged && freshRec.BackendUnit != ""
		if hasManagedBackend {
			curBe = inspectUnit(freshRec.BackendUnit, ops)
		}

		skipBackend := false
		var resumeAttempt uint32
		if freshRec.Reconcile != nil {
			resumeAttempt = freshRec.Reconcile.Attempt
		}

		if freshRec.Reconcile != nil &&
			freshRec.Reconcile.PendingRebindGeneration == freshRec.ConfigGeneration {
			if freshRec.Reconcile.Phase == config.RebindPhaseAwaitingProof {
				return nil
			}
			// OCL-R10-001: Expired proof or uncertain recovery marked INSPECT_ONLY
			// / MANUAL_INTERVENTION MUST NOT auto-reexecute restarts!
			if freshRec.Reconcile.Phase == config.RebindPhaseRecoveryNeeded &&
				(freshRec.Reconcile.Disposition == config.RecoveryInspectOnly ||
					freshRec.Reconcile.Disposition == config.RecoveryManual ||
					freshRec.Reconcile.LastErrorCode == "PROOF_DEADLINE_EXPIRED") {
				return nil
			}
			if freshRec.Reconcile.Phase == config.RebindPhaseApplying {
				if freshRec.Reconcile.OperationID != "" {
					opID = freshRec.Reconcile.OperationID
				}
				svcID := ""
				if freshRec.Identity != nil {
					svcID = freshRec.Identity.ServiceID
				}
				digest := computeServiceConfigDigest(freshRec)

				pubMatched := curPub.HasVerifiedIdentity()
				if pubMatched {
					ev, ok := readRuntimeConfigEvidence(freshRec.Profile, freshRec.Name, runtimeRolePublisher, svcID, digest, curPub.MainPID, curPub.InvocationID)
					pubMatched = ok && ev.ConfigGeneration == freshRec.ConfigGeneration
				}
				beMatched := true
				if hasManagedBackend {
					beMatched = curBe.HasVerifiedIdentity()
					if beMatched {
						beEv, ok := readRuntimeConfigEvidence(freshRec.Profile, freshRec.Name, runtimeRoleBackend, svcID, digest, curBe.MainPID, curBe.InvocationID)
						beMatched = ok && beEv.ConfigGeneration == freshRec.ConfigGeneration
					}
				}

				// Case 1: Intended runtime(s) already verified on targetGen.
				if pubMatched && beMatched {
					nextRetry := now.Add(reconcileBackoff(freshRec.Reconcile.Attempt, now.UnixNano()))
					if _, uerr := store.UpdateCAS(freshRec.Name, freshRec.Revision, func(r *config.ServiceRecord) error {
						r.Reconcile.OperationID = opID
						r.Reconcile.Phase = config.RebindPhaseAwaitingProof
						r.Reconcile.Disposition = ""
						r.Reconcile.BackendStep = config.StepVerified
						r.Reconcile.PublisherStep = config.StepVerified
						r.Reconcile.ProofDeadline = now.Add(defaultOperationProofTimeout).UTC().Format(time.RFC3339)
						r.Reconcile.NextRetryAt = nextRetry.UTC().Format(time.RFC3339)
						r.Reconcile.LastTransitionAt = now.UTC().Format(time.RFC3339)
						r.Reconcile.LastErrorCode = "CONFIG_REBIND_PENDING_READY"
						r.Reconcile.LastErrorDetail = fmt.Sprintf("recovered interrupted APPLYING operation %s; runtime already on gen %d", opID, freshRec.ConfigGeneration)
						return nil
					}); uerr != nil {
						rebindErr = fmt.Errorf("config rebind: recover APPLYING -> AWAITING_PROOF failed: %w", uerr)
					}
					return nil
				}

				// Case 2: Systemd restart/job still progressing OR publisher
				// already replaced relative to pre-execution snapshot.
				pubTransition := curPub.HasPendingTransition()
				beTransition := hasManagedBackend && curBe.HasPendingTransition()
				pubChanged := unitChangedFromSnapshot(curPub, freshRec.Reconcile.PreviousPublisherPID, freshRec.Reconcile.PreviousPublisherInvocationID)
				beChanged := hasManagedBackend && unitChangedFromSnapshot(curBe, freshRec.Reconcile.PreviousBackendPID, freshRec.Reconcile.PreviousBackendInvocationID)

				if pubTransition || beTransition || pubChanged {
					nextRetry := now.Add(reconcileBackoff(freshRec.Reconcile.Attempt, now.UnixNano()))
					if _, uerr := store.UpdateCAS(freshRec.Name, freshRec.Revision, func(r *config.ServiceRecord) error {
						r.Reconcile.OperationID = opID
						r.Reconcile.Phase = config.RebindPhaseAwaitingProof
						r.Reconcile.Disposition = ""
						r.Reconcile.ProofDeadline = now.Add(defaultOperationProofTimeout).UTC().Format(time.RFC3339)
						r.Reconcile.NextRetryAt = nextRetry.UTC().Format(time.RFC3339)
						r.Reconcile.LastTransitionAt = now.UTC().Format(time.RFC3339)
						r.Reconcile.LastErrorCode = "CONFIG_REBIND_PENDING_READY"
						r.Reconcile.LastErrorDetail = fmt.Sprintf("recovered interrupted APPLYING operation %s; publisher restart already in progress or runtime replaced", opID)
						return nil
					}); uerr != nil {
						rebindErr = fmt.Errorf("config rebind: recover progressing APPLYING failed: %w", uerr)
					}
					return nil
				}

				// Case 3 (OCL-R10-004): Partial managed-backend execution —
				// managed backend already restarted/verified, while publisher
				// is affirmatively proven UNEXECUTED -> resume ONLY publisher!
				pubProvenUnexecuted := (freshRec.Reconcile.PublisherStep == "" || freshRec.Reconcile.PublisherStep == config.StepPending) &&
					unitMatchesSnapshot(curPub, freshRec.Reconcile.PreviousPublisherPID, freshRec.Reconcile.PreviousPublisherInvocationID)
				beAlreadyExecuted := hasManagedBackend && (beMatched || beChanged ||
					freshRec.Reconcile.BackendStep == config.StepSubmitted ||
					freshRec.Reconcile.BackendStep == config.StepVerified)

				if beAlreadyExecuted && pubProvenUnexecuted {
					skipBackend = true
				} else {
					// Case 4 (OCL-R10-003): Affirmative full nonexecution predicate.
					beProvenUnexecuted := !hasManagedBackend ||
						((freshRec.Reconcile.BackendStep == "" || freshRec.Reconcile.BackendStep == config.StepPending) &&
							unitMatchesSnapshot(curBe, freshRec.Reconcile.PreviousBackendPID, freshRec.Reconcile.PreviousBackendInvocationID))
					if !(pubProvenUnexecuted && beProvenUnexecuted) {
						nextRetry := now.Add(reconcileBackoff(freshRec.Reconcile.Attempt, now.UnixNano()))
						if _, uerr := store.UpdateCAS(freshRec.Name, freshRec.Revision, func(r *config.ServiceRecord) error {
							r.Reconcile.OperationID = opID
							r.Reconcile.Phase = config.RebindPhaseRecoveryNeeded
							r.Reconcile.Disposition = config.RecoveryInspectOnly
							r.Reconcile.NextRetryAt = nextRetry.UTC().Format(time.RFC3339)
							r.Reconcile.LastTransitionAt = now.UTC().Format(time.RFC3339)
							r.Reconcile.LastErrorCode = "APPLYING_OUTCOME_UNCERTAIN"
							r.Reconcile.LastErrorDetail = "interrupted APPLYING operation cannot prove nonexecution (incomplete snapshot or runtime identity); inspect-only recovery active"
							return nil
						}); uerr != nil {
							rebindErr = fmt.Errorf("config rebind: record uncertain APPLYING failed: %w", uerr)
						}
						return nil
					}
				}
			}
		}

		// Persist APPLYING intent + pre-execution runtime snapshot + step states
		// BEFORE any external side effect (OCL-R7-002, OCL-R10-003, OCL-R10-004).
		initialBackendStep := config.StepNotRequired
		if hasManagedBackend {
			if skipBackend {
				initialBackendStep = config.StepVerified
			} else {
				initialBackendStep = config.StepPending
			}
		}
		applyingRec, aerr := store.UpdateCAS(freshRec.Name, freshRec.Revision, func(r *config.ServiceRecord) error {
			r.Reconcile = &config.ReconcileStatus{
				OperationID:                   opID,
				OperationKind:                 "rebind",
				Phase:                         config.RebindPhaseApplying,
				Disposition:                   "",
				BackendStep:                   initialBackendStep,
				PublisherStep:                 config.StepPending,
				ObservedGeneration:            rep.StateGeneration,
				LastGoodGeneration:            prevGoodGen,
				PendingRebindGeneration:       freshRec.ConfigGeneration,
				PreviousPublisherPID:          curPub.MainPID,
				PreviousPublisherInvocationID: curPub.InvocationID,
				PreviousPublisherJob:          curPub.ActiveJob,
				PreviousBackendPID:            curBe.MainPID,
				PreviousBackendInvocationID:   curBe.InvocationID,
				PreviousBackendJob:            curBe.ActiveJob,
				ExecutionStartedAt:            now.UTC().Format(time.RFC3339),
				ProofDeadline:                 now.Add(defaultOperationProofTimeout).UTC().Format(time.RFC3339),
				Attempt:                       resumeAttempt + 1,
				LastTransitionAt:              now.UTC().Format(time.RFC3339),
				FailureLayer:                  "config_rebind",
				ErrorClassification:           "transient",
				LastErrorCode:                 "CONFIG_REBIND_APPLYING",
				LastErrorDetail:               fmt.Sprintf("applying config generation %d", freshRec.ConfigGeneration),
				LastConfirmedStage:            rep.VerificationLevel,
				LastVerifiedPublicURL:         prevGoodURL,
				Terminal:                      false,
			}
			return nil
		})
		if aerr != nil {
			rebindErr = fmt.Errorf("config rebind: persist APPLYING phase failed: %w", aerr)
			return nil
		}

		executed = true
		var rebindErrCode, rebindErrDetail string
		finalBackendStep := initialBackendStep
		finalPublisherStep := config.StepPending

		if hasManagedBackend && !skipBackend {
			if u, uerr := store.UpdateCAS(applyingRec.Name, applyingRec.Revision, func(r *config.ServiceRecord) error {
				if r.Reconcile != nil && r.Reconcile.OperationID == opID {
					r.Reconcile.BackendStep = config.StepSubmitted
				}
				return nil
			}); uerr == nil {
				applyingRec = u
			}
			if berr := restartManagedBackendStrict(applyingRec, ops); berr != nil {
				finalBackendStep = config.StepUncertain
				rebindErrCode = "BACKEND_RESTART_FAILED"
				rebindErrDetail = berr.Error()
				rebindErr = fmt.Errorf("config rebind: %w", berr)
			} else {
				finalBackendStep = config.StepVerified
				if u, uerr := store.UpdateCAS(applyingRec.Name, applyingRec.Revision, func(r *config.ServiceRecord) error {
					if r.Reconcile != nil && r.Reconcile.OperationID == opID {
						r.Reconcile.BackendStep = config.StepVerified
					}
					return nil
				}); uerr == nil {
					applyingRec = u
				}
			}
		}

		if rebindErr == nil {
			if u, uerr := store.UpdateCAS(applyingRec.Name, applyingRec.Revision, func(r *config.ServiceRecord) error {
				if r.Reconcile != nil && r.Reconcile.OperationID == opID {
					r.Reconcile.PublisherStep = config.StepSubmitted
				}
				return nil
			}); uerr == nil {
				applyingRec = u
			}
			finalPublisherStep = config.StepSubmitted
			if out, serr := ops.systemctl("restart", applyingRec.SystemdUnit); serr != nil {
				finalPublisherStep = config.StepUncertain
				rebindErrCode = "CONFIG_REBIND_RESTART_FAILED"
				rebindErrDetail = fmt.Sprintf("publisher restart failed: %v (%s)", serr, strings.TrimSpace(out))
				rebindErr = fmt.Errorf("config rebind restart failed: %v (%s)", serr, strings.TrimSpace(out))
			} else if afterRec, aok, _ := store.Get(name); aok && afterRec.DesiredState != config.DesiredEnabled {
				_, _ = ops.systemctl("stop", applyingRec.SystemdUnit)
				if hasManagedBackend {
					_, _ = ops.systemctl("stop", applyingRec.BackendUnit)
				}
				rebindErr = fmt.Errorf("concurrent disable committed during config rebind for %q", name)
				return nil
			}
		}

		// Persist execution outcome BEFORE releasing the operation lock (OCL-R7-002/003).
		nextRetry := now.Add(reconcileBackoff(resumeAttempt, now.UnixNano()))
		phase := config.RebindPhaseAwaitingProof
		disp := config.RecoveryDisposition("")
		if rebindErrCode == "" {
			rebindErrCode = "CONFIG_REBIND_PENDING_READY"
			rebindErrDetail = fmt.Sprintf("restarted for config generation %d; awaiting runtime proof", applyingRec.ConfigGeneration)
		} else {
			phase = config.RebindPhaseRecoveryNeeded
			disp = config.RecoveryReexecute
		}
		if _, uerr := store.UpdateCAS(applyingRec.Name, applyingRec.Revision, func(r *config.ServiceRecord) error {
			r.Reconcile = &config.ReconcileStatus{
				OperationID:                   opID,
				OperationKind:                 "rebind",
				Phase:                         phase,
				Disposition:                   disp,
				BackendStep:                   finalBackendStep,
				PublisherStep:                 finalPublisherStep,
				ObservedGeneration:            rep.StateGeneration,
				LastGoodGeneration:            prevGoodGen,
				PendingRebindGeneration:       applyingRec.ConfigGeneration,
				PreviousPublisherPID:          curPub.MainPID,
				PreviousPublisherInvocationID: curPub.InvocationID,
				PreviousPublisherJob:          curPub.ActiveJob,
				PreviousBackendPID:            curBe.MainPID,
				PreviousBackendInvocationID:   curBe.InvocationID,
				PreviousBackendJob:            curBe.ActiveJob,
				ExecutionStartedAt:            now.UTC().Format(time.RFC3339),
				ProofDeadline:                 now.Add(defaultOperationProofTimeout).UTC().Format(time.RFC3339),
				Attempt:                       resumeAttempt + 1,
				NextRetryAt:                   nextRetry.UTC().Format(time.RFC3339),
				LastTransitionAt:              now.UTC().Format(time.RFC3339),
				FailureLayer:                  "config_rebind",
				ErrorClassification:           "transient",
				LastErrorCode:                 rebindErrCode,
				LastErrorDetail:               rebindErrDetail,
				LastConfirmedStage:            rep.VerificationLevel,
				LastVerifiedPublicURL:         prevGoodURL,
				Terminal:                      false,
			}
			return nil
		}); uerr != nil && rebindErr == nil {
			rebindErr = fmt.Errorf("config rebind state persist failed: %w", uerr)
		}
		return nil
	})
	if lockErr != nil {
		return executed, fmt.Errorf("config rebind operation lock failed: %w", lockErr)
	}
	return executed, rebindErr
}

// executeCoordinatedRecovery executes ordinary automatic recovery using the
// SAME canonical operation ownership, durable step submission, and affirmative
// interrupted-recovery semantics as rebind (OCL-R7-001, OCL-R7-004,
// OCL-R10-010, OCL-R11-006, OCL-R11-007).
func executeCoordinatedRecovery(
	store *config.ServiceStore,
	rec config.ServiceRecord,
	k *identity.KeyPair,
	keyID string,
	layer, classification, errCode, errDetail string,
	rep ServiceStatusReport,
	prevGoodGen int64,
	prevGoodURL string,
	attempt uint32,
	ops serviceOps,
	now time.Time,
) error {
	opID, err := mintRuntimeInstanceID()
	if err != nil {
		return fmt.Errorf("recovery: mint operation id failed: %w", err)
	}
	var recErr error
	lockErr := withServiceOperationLock(rec.Profile, rec.Name, func() error {
		freshRec, fok, ferr := store.Get(rec.Name)
		if ferr != nil {
			recErr = fmt.Errorf("recovery reload service %q: %w", rec.Name, ferr)
			return nil
		}
		if !fok || freshRec.DesiredState != config.DesiredEnabled {
			return nil
		}
		// OCL-R8-005: Re-check retry backoff under the lock so two competing
		// reconcilers observing the same failure do not both execute recovery.
		if freshRec.Reconcile != nil && freshRec.Reconcile.NextRetryAt != "" {
			if nextAt, perr := time.Parse(time.RFC3339, freshRec.Reconcile.NextRetryAt); perr == nil && now.Before(nextAt) {
				return nil
			}
		}
		// OCL-R11-006: Respect canonical admission policy (never blindly
		// re-execute INSPECT_ONLY or conflicting removal operations).
		adm := evaluateOperationAdmission(freshRec.Reconcile, "recovery", freshRec.ConfigGeneration)
		if adm.Action == AdmissionInspectOnlyExisting || adm.Action == AdmissionRejectConflict {
			return nil
		}

		// OCL-R10-010: Recompute failure classification under the operation lock
		// when credentials are available so stale pre-lock observations never
		// trigger unnecessary or misclassified side effects.
		if k != nil {
			liveRep := inspectServiceStatus(freshRec, k, keyID, ops)
			rep = liveRep
			layer, classification, errCode = classifyFailureLayer(liveRep)
			if classification == "terminal" || liveRep.State == ServiceStateServing {
				return nil
			}
		}

		curPub := inspectUnit(freshRec.SystemdUnit, ops)
		hasManagedBackend := freshRec.BackendMode == config.BackendManaged && freshRec.BackendUnit != ""
		var curBe UnitInspection
		if hasManagedBackend {
			curBe = inspectUnit(freshRec.BackendUnit, ops)
		}

		// OCL-R11-007: Interrupted recovery APPLYING uses the SAME affirmative
		// nonexecution predicate and preserves existing OperationID!
		if freshRec.Reconcile != nil && freshRec.Reconcile.Phase == config.RebindPhaseApplying && freshRec.Reconcile.OperationKind == "recovery" {
			if freshRec.Reconcile.OperationID != "" {
				opID = freshRec.Reconcile.OperationID
			}
			inProgressOrChanged := curPub.HasPendingTransition() ||
				(hasManagedBackend && curBe.HasPendingTransition()) ||
				unitChangedFromSnapshot(curPub, freshRec.Reconcile.PreviousPublisherPID, freshRec.Reconcile.PreviousPublisherInvocationID) ||
				(hasManagedBackend && unitChangedFromSnapshot(curBe, freshRec.Reconcile.PreviousBackendPID, freshRec.Reconcile.PreviousBackendInvocationID))
			if inProgressOrChanged {
				nextRetry := now.Add(reconcileBackoff(attempt, now.UnixNano()))
				_, _ = store.UpdateCAS(freshRec.Name, freshRec.Revision, func(r *config.ServiceRecord) error {
					r.Reconcile.Phase = config.RebindPhaseAwaitingProof
					r.Reconcile.NextRetryAt = nextRetry.UTC().Format(time.RFC3339)
					r.Reconcile.LastTransitionAt = now.UTC().Format(time.RFC3339)
					r.Reconcile.LastErrorCode = "RECOVERY_PENDING_READY"
					return nil
				})
				return nil
			}
			// Affirmative nonexecution required before resuming an interrupted
			// recovery that already had a submitted step or incomplete snapshot.
			alreadySubmitted := freshRec.Reconcile.BackendStep == config.StepSubmitted ||
				freshRec.Reconcile.PublisherStep == config.StepSubmitted
			pubUnchanged := unitMatchesSnapshot(curPub, freshRec.Reconcile.PreviousPublisherPID, freshRec.Reconcile.PreviousPublisherInvocationID)
			beUnchanged := !hasManagedBackend || unitMatchesSnapshot(curBe, freshRec.Reconcile.PreviousBackendPID, freshRec.Reconcile.PreviousBackendInvocationID)
			if alreadySubmitted || !(pubUnchanged && beUnchanged) {
				nextRetry := now.Add(reconcileBackoff(attempt, now.UnixNano()))
				_, _ = store.UpdateCAS(freshRec.Name, freshRec.Revision, func(r *config.ServiceRecord) error {
					r.Reconcile.Phase = config.RebindPhaseRecoveryNeeded
					r.Reconcile.Disposition = config.RecoveryInspectOnly
					r.Reconcile.NextRetryAt = nextRetry.UTC().Format(time.RFC3339)
					r.Reconcile.LastTransitionAt = now.UTC().Format(time.RFC3339)
					r.Reconcile.LastErrorCode = "RECOVERY_OUTCOME_UNCERTAIN"
					r.Reconcile.LastErrorDetail = "interrupted recovery operation cannot prove nonexecution; inspect-only mode active"
					return nil
				})
				return nil
			}
		}

		targetGen := freshRec.ConfigGeneration
		if targetGen <= 0 {
			targetGen = 1
		}
		admitted, aerr := admitServiceOperationCAS(
			store, freshRec.Name, freshRec.Revision, opID, "recovery", targetGen,
			curPub, curBe, hasManagedBackend, prevGoodGen, prevGoodURL, attempt+1,
			rep.VerificationLevel, fmt.Sprintf("recovering %s layer failure (%s)", layer, errCode), now,
		)
		if aerr != nil {
			recErr = fmt.Errorf("recovery admit APPLYING failed: %w", aerr)
			return nil
		}
		freshRec = admitted

		var execErr error
		finalBackendStep := freshRec.Reconcile.BackendStep
		finalPublisherStep := freshRec.Reconcile.PublisherStep

		if layer == "backend" && hasManagedBackend {
			// OCL-R11-007: Durably persist StepSubmitted BEFORE external execution!
			if u, uerr := store.UpdateCAS(freshRec.Name, freshRec.Revision, func(r *config.ServiceRecord) error {
				if r.Reconcile != nil && r.Reconcile.OperationID == opID {
					r.Reconcile.BackendStep = config.StepSubmitted
				}
				return nil
			}); uerr != nil {
				recErr = fmt.Errorf("recovery persist backend StepSubmitted failed: %w", uerr)
				return nil
			} else {
				freshRec = u
			}
			finalBackendStep = config.StepSubmitted
			if berr := restartManagedBackendStrict(freshRec, ops); berr != nil {
				finalBackendStep = config.StepUncertain
				errCode = "BACKEND_RESTART_FAILED"
				errDetail = berr.Error()
				execErr = berr
			} else if afterRec, aok, _ := store.Get(rec.Name); aok && afterRec.DesiredState != config.DesiredEnabled {
				_, _ = ops.systemctl("stop", freshRec.BackendUnit)
				recErr = fmt.Errorf("concurrent disable committed during backend restart for %q", rec.Name)
				return nil
			} else {
				finalBackendStep = config.StepVerified
			}
		} else if rep.ProcessState != "active" && freshRec.SystemdUnit != "" {
			if hasManagedBackend {
				if u, uerr := store.UpdateCAS(freshRec.Name, freshRec.Revision, func(r *config.ServiceRecord) error {
					if r.Reconcile != nil && r.Reconcile.OperationID == opID {
						r.Reconcile.BackendStep = config.StepSubmitted
					}
					return nil
				}); uerr != nil {
					recErr = fmt.Errorf("recovery persist backend StepSubmitted failed: %w", uerr)
					return nil
				} else {
					freshRec = u
				}
				finalBackendStep = config.StepSubmitted
			}
			if berr := startManagedBackendStrict(freshRec, ops); berr != nil {
				finalBackendStep = config.StepUncertain
				errCode = "BACKEND_START_FAILED"
				errDetail = berr.Error()
				execErr = berr
			} else {
				if hasManagedBackend {
					finalBackendStep = config.StepVerified
					if u, uerr := store.UpdateCAS(freshRec.Name, freshRec.Revision, func(r *config.ServiceRecord) error {
						if r.Reconcile != nil && r.Reconcile.OperationID == opID {
							r.Reconcile.BackendStep = config.StepVerified
						}
						return nil
					}); uerr == nil {
						freshRec = u
					}
				}
				// OCL-R11-007: Durably persist publisher StepSubmitted BEFORE systemctl start!
				if u, uerr := store.UpdateCAS(freshRec.Name, freshRec.Revision, func(r *config.ServiceRecord) error {
					if r.Reconcile != nil && r.Reconcile.OperationID == opID {
						r.Reconcile.PublisherStep = config.StepSubmitted
					}
					return nil
				}); uerr != nil {
					recErr = fmt.Errorf("recovery persist publisher StepSubmitted failed: %w", uerr)
					return nil
				} else {
					freshRec = u
				}
				finalPublisherStep = config.StepSubmitted
				if out, serr := ops.systemctl("start", freshRec.SystemdUnit); serr != nil {
					finalPublisherStep = config.StepUncertain
					errCode = "SYSTEMD_START_FAILED"
					errDetail = fmt.Sprintf("%v (%s)", serr, strings.TrimSpace(out))
					execErr = fmt.Errorf("systemd start %s failed: %v (%s)", freshRec.SystemdUnit, serr, strings.TrimSpace(out))
				} else if afterRec, aok, _ := store.Get(rec.Name); aok && afterRec.DesiredState != config.DesiredEnabled {
					_, _ = ops.systemctl("stop", freshRec.SystemdUnit)
					if hasManagedBackend {
						_, _ = ops.systemctl("stop", freshRec.BackendUnit)
					}
					recErr = fmt.Errorf("concurrent disable committed during restart for %q", rec.Name)
					return nil
				}
			}
		}

		nextRetry := now.Add(reconcileBackoff(attempt, now.UnixNano()))
		if _, uerr := store.UpdateCAS(freshRec.Name, freshRec.Revision, func(r *config.ServiceRecord) error {
			r.Reconcile = &config.ReconcileStatus{
				OperationID:                   opID,
				OperationKind:                 "recovery",
				Phase:                         config.RebindPhaseRecoveryNeeded,
				Disposition:                   config.RecoveryReexecute,
				BackendStep:                   finalBackendStep,
				PublisherStep:                 finalPublisherStep,
				ObservedGeneration:            rep.StateGeneration,
				LastGoodGeneration:            prevGoodGen,
				PendingRebindGeneration:       targetGen,
				PreviousPublisherPID:          curPub.MainPID,
				PreviousPublisherInvocationID: curPub.InvocationID,
				PreviousPublisherJob:          curPub.ActiveJob,
				PreviousBackendPID:            curBe.MainPID,
				PreviousBackendInvocationID:   curBe.InvocationID,
				PreviousBackendJob:            curBe.ActiveJob,
				ExecutionStartedAt:            now.UTC().Format(time.RFC3339),
				ProofDeadline:                 now.Add(defaultOperationProofTimeout).UTC().Format(time.RFC3339),
				Attempt:                       attempt + 1,
				NextRetryAt:                   nextRetry.UTC().Format(time.RFC3339),
				LastTransitionAt:              now.UTC().Format(time.RFC3339),
				FailureLayer:                  layer,
				ErrorClassification:           classification,
				LastErrorCode:                 errCode,
				LastErrorDetail:               errDetail,
				LastConfirmedStage:            rep.VerificationLevel,
				LastVerifiedPublicURL:         prevGoodURL,
				Terminal:                      false,
			}
			return nil
		}); uerr != nil {
			recErr = uerr
			return nil
		}
		if execErr != nil {
			recErr = execErr
		}
		return nil
	})
	if lockErr != nil {
		return fmt.Errorf("recovery operation lock failed: %w", lockErr)
	}
	return recErr
}
