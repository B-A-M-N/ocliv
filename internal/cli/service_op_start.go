package cli

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/apperr"
	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/identity"
)

// executeCoordinatedStart is the canonical cross-process coordinated startup
// authority (OCL-R10-002, OCL-R10-008, OCL-R11-001, OCL-R11-006). Every side
// effect — provisioning, StartupGeneration bump, operation admission/recovery,
// managed backend enable/start, local probe, remote enable, DesiredEnabled
// commit, publisher enable/start, and rollback — executes under the
// per-service operation lock with an admitted OperationID retained through
// readiness settlement.
func executeCoordinatedStart(
	store *config.ServiceStore,
	req serviceStartRequest,
	k *identity.KeyPair,
	keyID string,
	relayURL string,
	ops serviceOps,
) (serviceStartOutcome, int, error) {
	return executeCoordinatedStartOpts(store, req, k, keyID, relayURL, ops, false)
}

// executeCoordinatedStartOpts is the start authority. fenceHeld=true means the
// caller (e.g. reconcileServiceOnce recovery) already holds the in-process
// per-service fence, which is not reentrant.
func executeCoordinatedStartOpts(
	store *config.ServiceStore,
	req serviceStartRequest,
	k *identity.KeyPair,
	keyID string,
	relayURL string,
	ops serviceOps,
	fenceHeld bool,
) (serviceStartOutcome, int, error) {
	var out serviceStartOutcome
	name := req.Name

	opID, err := mintRuntimeInstanceID()
	if err != nil {
		return out, apperr.ExitInternal, fmt.Errorf("service start: mint operation id failed: %w", err)
	}

	rec0, ok0, err0 := store.Get(name)
	if err0 != nil || !ok0 {
		return out, apperr.ExitCLIValidation, fmt.Errorf("unknown service %q", name)
	}
	out.Record = rec0

	if !fenceHeld {
		fence := serviceFence(name)
		fence.Lock()
		defer fence.Unlock()
	}

	var exitCode int
	var opErr error
	var settledRec config.ServiceRecord
	var startNow time.Time
	var continueVerifyOnly bool

	lockErr := withServiceOperationLock(rec0.Profile, rec0.Name, func() error {
		startNow = time.Now()
		rec, ok, err := store.Get(name)
		if err != nil || !ok {
			exitCode = apperr.ExitCLIValidation
			opErr = fmt.Errorf("unknown service %q", name)
			return nil
		}
		if err := validateIdentitySchemaVersion(rec); err != nil {
			exitCode = apperr.ExitAuth
			opErr = fmt.Errorf("service start: %w", err)
			return nil
		}
		if identityNeedsBinding(rec) {
			migrated, merr := migrateLegacyServiceIdentity(store, rec, k, keyID, relayURL, ops)
			if merr != nil {
				exitCode = apperr.ExitAuth
				opErr = fmt.Errorf("service start: %w", merr)
				return nil
			}
			rec = migrated
		}
		if oerr := verifyServiceIdentityOwnership(rec, keyID, relayURL); oerr != nil {
			exitCode = apperr.ExitAuth
			opErr = fmt.Errorf("service start: %w", oerr)
			return nil
		}
		out.Record = rec

		targetGen := rec.ConfigGeneration
		if targetGen <= 0 {
			targetGen = 1
		}

		// OCL-R11-006: Evaluate canonical admission policy before mutating state.
		adm := evaluateOperationAdmission(rec.Reconcile, "start", targetGen)
		if adm.Action == AdmissionRejectConflict {
			exitCode = apperr.ExitInternal
			opErr = fmt.Errorf("service start: %s", adm.ConflictDetail)
			return nil
		}
		if adm.Action == AdmissionContinueVerify && rec.DesiredState == config.DesiredEnabled {
			opID = adm.ExistingOperationID
			out.OperationID = opID
			settledRec = rec
			continueVerifyOnly = true
			return nil
		}
		recoveringInterruptedStart := adm.Action == AdmissionRecoverExisting
		if recoveringInterruptedStart && adm.ExistingOperationID != "" {
			opID = adm.ExistingOperationID
		}
		out.OperationID = opID

		// 1. Provision user-level supervisor units & 0600 env file.
		if ops.provision != nil {
			if perr := ops.provision(rec, ops); perr != nil {
				_, _ = store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
					r.LastFailure = perr.Error()
					return nil
				})
				exitCode = apperr.ExitInternal
				opErr = fmt.Errorf("service start: supervisor provisioning failed: %w", perr)
				return nil
			}
		}

		// 2. Snapshot pre-execution units, bump StartupGeneration, and durably
		//    admit (or recover) OperationID in APPLYING phase BEFORE any side effect.
		curPub := inspectUnit(rec.SystemdUnit, ops)
		hasManagedBackend := rec.BackendMode == config.BackendManaged && rec.BackendUnit != ""
		var curBe UnitInspection
		if hasManagedBackend {
			curBe = inspectUnit(rec.BackendUnit, ops)
		}
		prevDesired := rec.DesiredState
		if recoveringInterruptedStart && prevDesired == config.DesiredStarting {
			prevDesired = config.DesiredConfigured
		}

		// Determine if backend step was already completed before interruption (OCL-R11-001).
		backendAlreadyReady := recoveringInterruptedStart && hasManagedBackend &&
			rec.Reconcile != nil && rec.Reconcile.BackendStep == config.StepVerified &&
			curBe.ActiveState == "active"

		backendStep := config.StepNotRequired
		if hasManagedBackend {
			if backendAlreadyReady {
				backendStep = config.StepVerified
			} else {
				backendStep = config.StepPending
			}
		}
		supersededID := ""
		supersededReason := ""
		if adm.Action == AdmissionSupersedeExisting {
			supersededID = adm.ExistingOperationID
			supersededReason = adm.SupersessionReason
		}

		startedRec, err := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			if r.DesiredState != config.DesiredEnabled {
				r.DesiredState = config.DesiredStarting
			}
			if r.ConfigGeneration <= 0 {
				r.ConfigGeneration = 1
			}
			if !recoveringInterruptedStart || r.StartupGeneration == 0 {
				r.StartupGeneration++
			}
			r.LastFailure = ""
			r.LastRecoveryAction = ""
			r.Reconcile = &config.ReconcileStatus{
				OperationID:                   opID,
				OperationKind:                 "start",
				SupersededOperationID:         supersededID,
				SupersededReason:              supersededReason,
				Phase:                         config.RebindPhaseApplying,
				BackendStep:                   backendStep,
				PublisherStep:                 config.StepPending,
				PendingRebindGeneration:       targetGen,
				PreviousPublisherPID:          curPub.MainPID,
				PreviousPublisherInvocationID: curPub.InvocationID,
				PreviousPublisherJob:          curPub.ActiveJob,
				PreviousBackendPID:            curBe.MainPID,
				PreviousBackendInvocationID:   curBe.InvocationID,
				PreviousBackendJob:            curBe.ActiveJob,
				ExecutionStartedAt:            startNow.UTC().Format(time.RFC3339),
				ProofDeadline:                 startNow.Add(defaultOperationProofTimeout).UTC().Format(time.RFC3339),
				Attempt:                       1,
				LastTransitionAt:              startNow.UTC().Format(time.RFC3339),
				FailureLayer:                  "start",
				ErrorClassification:           "transient",
				LastErrorCode:                 "OPERATION_APPLYING",
				LastErrorDetail:               fmt.Sprintf("starting service %s (config generation %d)", r.Name, targetGen),
				LastVerifiedPublicURL:         r.PublicURL,
			}
			return nil
		})
		if err != nil {
			exitCode = apperr.ExitInternal
			opErr = err
			return nil
		}
		rec = startedRec
		out.Record = rec
		startGen := rec.StartupGeneration

		rollbackStartup := func(failMsg, recovery string, stopBackend, disableRemote bool) {
			if stopBackend && hasManagedBackend {
				_, _ = ops.systemctl("stop", rec.BackendUnit)
			}
			if disableRemote && prevDesired != config.DesiredEnabled && rec.PublicationID != "" {
				_, _, _ = ops.mgmtCall(relayURL, k, keyID, http.MethodPost, "/v1/agent/mcp-routes/"+rec.PublicationID+"/disable")
			}
			_, _ = store.UpdateCAS(rec.Name, 0, func(r *config.ServiceRecord) error {
				if r.DesiredState != config.DesiredDisabled && r.StartupGeneration == startGen && prevDesired != config.DesiredEnabled {
					r.DesiredState = prevDesired
				}
				r.LastFailure = failMsg
				if recovery != "" {
					r.LastRecoveryAction = recovery
				}
				if r.Reconcile != nil && r.Reconcile.OperationID == opID {
					r.Reconcile.Phase = config.RebindPhaseRecoveryNeeded
					r.Reconcile.Disposition = config.RecoveryManual
					r.Reconcile.LastTransitionAt = time.Now().UTC().Format(time.RFC3339)
					r.Reconcile.LastErrorCode = "START_FAILED"
					r.Reconcile.LastErrorDetail = failMsg
				}
				return nil
			})
		}

		// 3. If managed backend and not already verified during interrupted start, enable and start it.
		backendStartedByUs := false
		if hasManagedBackend && !backendAlreadyReady {
			if outStr, berr := ops.systemctl("enable", rec.BackendUnit); berr != nil {
				if req.RequirePersistence {
					msg := fmt.Sprintf("could not enable backend unit %s for reboot persistence: %v (%s)", rec.BackendUnit, berr, strings.TrimSpace(outStr))
					rollbackStartup(msg, "verify systemd user session and retry", false, false)
					exitCode = apperr.ExitInternal
					opErr = fmt.Errorf("service start: %s", msg)
					return nil
				}
				fmt.Fprintf(os.Stderr, "warning: could not enable backend unit %s for reboot persistence: %v (%s)\n", rec.BackendUnit, berr, strings.TrimSpace(outStr))
			}
			if updatedBe, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
				if r.Reconcile != nil && r.Reconcile.OperationID == opID {
					r.Reconcile.BackendStep = config.StepSubmitted
				}
				return nil
			}); uerr == nil {
				rec = updatedBe
			}
			if outStr, berr := ops.systemctl("start", rec.BackendUnit); berr != nil {
				msg := fmt.Sprintf("managed backend %s failed: %v (%s)", rec.BackendUnit, berr, strings.TrimSpace(outStr))
				rollbackStartup(msg, "check `systemctl --user status "+rec.BackendUnit+"` and retry", false, false)
				exitCode = apperr.ExitLocalTarget
				opErr = fmt.Errorf("service start: %s", msg)
				return nil
			}
			backendStartedByUs = true
			if updatedBe, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
				if r.Reconcile != nil && r.Reconcile.OperationID == opID {
					r.Reconcile.BackendStep = config.StepVerified
				}
				return nil
			}); uerr == nil {
				rec = updatedBe
			}
		}

		// 4. Validate local backend reachability before mutating relay state.
		if len(rec.StdioCmd) == 0 {
			target, _, err := localTargetFromURL(rec.LocalURL)
			if err != nil {
				rollbackStartup(err.Error(), "", backendStartedByUs, false)
				exitCode = apperr.ExitCLIValidation
				opErr = err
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
				if _, gerr := checkStartupGenerationCurrent(store, name, startGen); gerr != nil {
					rollbackStartup(gerr.Error(), "", backendStartedByUs, false)
					exitCode = apperr.ExitAuth
					opErr = fmt.Errorf("service start: %w", gerr)
					return nil
				}
				time.Sleep(250 * time.Millisecond)
			}
			if perr != nil {
				msg := fmt.Sprintf("local backend unreachable at %s: %v", target, perr)
				rollbackStartup(msg, "ensure the local backend is listening and retry `ocliv service start "+name+"`", backendStartedByUs, false)
				exitCode = apperr.ExitLocalTarget
				opErr = fmt.Errorf("service start: %s", msg)
				return nil
			}
		}

		// 5. Recheck startup generation BEFORE mutating remote publication state.
		freshRec, gerr := checkStartupGenerationCurrent(store, name, startGen)
		if gerr != nil {
			if backendStartedByUs && rec.BackendUnit != "" {
				_, _ = ops.systemctl("stop", rec.BackendUnit)
			}
			exitCode = apperr.ExitAuth
			opErr = fmt.Errorf("service start: %w", gerr)
			return nil
		}
		rec = freshRec

		// 6. Enable publication on relay if it already exists.
		if rec.PublicationID != "" {
			st, body, callErr := ops.mgmtCall(relayURL, k, keyID, http.MethodPost, "/v1/agent/mcp-routes/"+rec.PublicationID+"/enable")
			if callErr != nil {
				msg := fmt.Sprintf("relay enable failed: %v", callErr)
				rollbackStartup(msg, "check relay connectivity and retry", backendStartedByUs, false)
				exitCode = apperr.ExitRelayTLS
				opErr = fmt.Errorf("service start: %s", msg)
				return nil
			}
			if st != http.StatusOK && st != http.StatusNotFound {
				msg := fmt.Sprintf("relay enable returned %d: %s", st, strings.TrimSpace(string(body)))
				rollbackStartup(msg, "", backendStartedByUs, false)
				exitCode = apperr.ExitAuth
				opErr = fmt.Errorf("service start: %s", msg)
				return nil
			}
		}

		// 7. Commit DesiredEnabled via CAS, fenced on StartupGeneration and non-disabled state.
		updated, err := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			if r.DesiredState == config.DesiredDisabled {
				return fmt.Errorf("concurrent disable committed during startup for %q", name)
			}
			if r.StartupGeneration != startGen {
				return fmt.Errorf("startup generation superseded for %q", name)
			}
			r.DesiredState = config.DesiredEnabled
			r.LastRecoveryAction = ""
			return nil
		})
		if err != nil {
			if backendStartedByUs && rec.BackendUnit != "" {
				_, _ = ops.systemctl("stop", rec.BackendUnit)
			}
			if prevDesired != config.DesiredEnabled && rec.PublicationID != "" {
				_, _, _ = ops.mgmtCall(relayURL, k, keyID, http.MethodPost, "/v1/agent/mcp-routes/"+rec.PublicationID+"/disable")
			}
			exitCode = apperr.ExitAuth
			opErr = err
			return nil
		}
		rec = updated
		out.Record = rec

		// 8. Enable publisher for persistence and verify configuration when requested.
		if outStr, eerr := ops.systemctl("enable", rec.SystemdUnit); eerr != nil {
			if req.RequirePersistence {
				msg := fmt.Sprintf("could not enable publisher unit %s for reboot persistence: %v (%s)", rec.SystemdUnit, eerr, strings.TrimSpace(outStr))
				rollbackStartup(msg, "verify systemd user session and retry", backendStartedByUs, true)
				exitCode = apperr.ExitInternal
				opErr = fmt.Errorf("service start: %s", msg)
				return nil
			}
			fmt.Fprintf(os.Stderr, "warning: could not enable publisher unit %s for reboot persistence: %v (%s)\n", rec.SystemdUnit, eerr, strings.TrimSpace(outStr))
		}
		if req.RequirePersistence {
			pv := verifyRebootPersistence(rec, ops)
			out.Persistence = pv
			if !pv.PersistenceConfigured {
				rollbackStartup("persistence configuration check failed: "+pv.FailureReason, "fix persistence prerequisites and retry", backendStartedByUs, true)
				exitCode = apperr.ExitInternal
				opErr = fmt.Errorf("service start: persistence configuration check failed: %s", pv.FailureReason)
				return nil
			}
		} else if u := strings.TrimSpace(os.Getenv("USER")); u != "" {
			if lout, lerr := runLoginctl(ops, "show-user", u, "-p", "Linger", "--value"); lerr == nil {
				if strings.TrimSpace(lout) == "no" {
					if _, eerr := runLoginctl(ops, "enable-linger", u); eerr != nil {
						fmt.Fprintf(os.Stderr, "warning: systemd user lingering is disabled for %q; service will stop on logout unless you run `sudo loginctl enable-linger %s`\n", u, u)
					}
				}
			}
		}

		// 9. Start (or controlled-restart if ConfigGeneration advanced on an active unit)
		//    the publisher unit under the admitted operation.
		needRebindRestart := rec.ConfigGeneration > rec.AppliedConfigGeneration &&
			inspectUnit(rec.SystemdUnit, ops).ActiveState == "active"
		if needRebindRestart && hasManagedBackend {
			if berr := restartManagedBackendStrict(rec, ops); berr != nil {
				rollbackStartup(berr.Error(), "check managed backend logs with `systemctl --user status "+rec.BackendUnit+"`", backendStartedByUs, false)
				exitCode = apperr.ExitInternal
				opErr = fmt.Errorf("service start: %w", berr)
				return nil
			}
		}
		startAction := "start"
		if needRebindRestart {
			startAction = "restart"
		}
		if updatedPub, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			if r.Reconcile != nil && r.Reconcile.OperationID == opID {
				r.Reconcile.PublisherStep = config.StepSubmitted
			}
			return nil
		}); uerr == nil {
			rec = updatedPub
		}
		if outStr, serr := ops.systemctl(startAction, rec.SystemdUnit); serr != nil {
			msg := fmt.Sprintf("systemd %s %s failed: %v (%s)", startAction, rec.SystemdUnit, serr, outStr)
			rollbackStartup(msg, "run `ocliv service start "+name+" --foreground` or check `systemctl --user status "+rec.SystemdUnit+"`", backendStartedByUs, true)
			exitCode = apperr.ExitInternal
			opErr = fmt.Errorf("service start: %s", msg)
			return nil
		}

		// Transition operation to AWAITING_PROOF BEFORE releasing the operation lock.
		awaitingRec, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			if r.Reconcile != nil && r.Reconcile.OperationID == opID {
				r.Reconcile.Phase = config.RebindPhaseAwaitingProof
				r.Reconcile.LastTransitionAt = time.Now().UTC().Format(time.RFC3339)
				r.Reconcile.LastErrorCode = "START_AWAITING_PROOF"
				r.Reconcile.LastErrorDetail = fmt.Sprintf("publisher %sed; awaiting runtime verification for generation %d", startAction, targetGen)
			}
			return nil
		})
		if uerr != nil {
			exitCode = apperr.ExitInternal
			opErr = fmt.Errorf("service start: persist AWAITING_PROOF failed: %w", uerr)
			return nil
		}
		settledRec = awaitingRec
		out.Record = awaitingRec
		return nil
	})
	if lockErr != nil {
		return out, apperr.ExitInternal, fmt.Errorf("service start: operation lock failed: %w", lockErr)
	}
	if opErr != nil {
		return out, exitCode, opErr
	}
	_ = continueVerifyOnly

	// 10. Poll readiness outside the operation lock, then settle strictly under
	//     our admitted opID (OCL-R10-002, OCL-R10-006).
	var rep ServiceStatusReport
	wantGen := settledRec.ConfigGeneration
	if wantGen <= 0 {
		wantGen = 1
	}
	for attempt := 0; attempt < 15; attempt++ {
		rep = inspectServiceStatus(settledRec, k, keyID, ops)
		if rep.State == ServiceStateFaulted || rep.State == ServiceStateRevoked {
			break
		}
		if rep.State == ServiceStateServing {
			if !req.WaitReady || rep.ObservedConfigGeneration == wantGen {
				break
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	out.Status = rep
	settlement, uerr := settleServiceReadinessForOpCAS(store, settledRec.Name, settledRec.Revision, opID, wantGen, rep, 0, settledRec.PublicURL, time.Now())
	if uerr != nil {
		return out, apperr.ExitInternal, fmt.Errorf("service %q durable settlement failed (state=%s): %w", settledRec.Name, rep.State, uerr)
	}
	out.Record = settlement.Record
	out.ConfigurationApplied = settlement.ConfigurationApplied
	out.CurrentRuntimeVerified = settlement.CurrentRuntimeVerified
	out.PendingVerification = settlement.PendingVerification

	if req.WaitReady && (!settlement.CurrentRuntimeVerified || settlement.PendingVerification) {
		return out, apperr.ExitInternal, fmt.Errorf("service %q is serving transport but current runtime configuration generation %d is unverified", settledRec.Name, wantGen)
	}
	if rep.State == ServiceStateServing || (!req.WaitReady && rep.State == ServiceStateStarting) {
		return out, apperr.ExitOK, nil
	}
	return out, apperr.ExitInternal, fmt.Errorf("service %q did not reach serving state (state=%s health=%s)", settledRec.Name, rep.State, rep.Health)
}
