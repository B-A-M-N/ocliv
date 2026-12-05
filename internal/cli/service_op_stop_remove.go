package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/identity"
)

// executeCoordinatedStop serializes the ENTIRE stop/disable lifecycle —
// persisting DesiredDisabled, remote disable + public denial verification,
// local systemd unit shutdown, and durable settlement — under the canonical
// per-service operation lock (OCL-R10-008, OCL-R11-006, OCL-R11-009).
func executeCoordinatedStop(
	store *config.ServiceStore,
	rec config.ServiceRecord,
	k *identity.KeyPair,
	keyID string,
	ops serviceOps,
) serviceStopResult {
	res := serviceStopResult{
		Name:          rec.Name,
		PublicationID: rec.PublicationID,
		RetainedURL:   rec.PublicURL,
	}
	opID, err := mintRuntimeInstanceID()
	if err != nil {
		res.State = "STOP_UNCONFIRMED"
		res.Detail = "failed to mint stop operation id: " + err.Error()
		return res
	}
	res.OperationID = opID
	lockErr := withServiceOperationLock(rec.Profile, rec.Name, func() error {
		freshRec, fok, ferr := store.Get(rec.Name)
		if ferr != nil {
			res.State = ServiceStateUnknown
			res.Detail = "failed to load service before stop: " + ferr.Error()
			return nil
		}
		if fok {
			rec = freshRec
			res.PublicationID = rec.PublicationID
			res.RetainedURL = rec.PublicURL
		}
		prevDesired := rec.DesiredState
		adm := evaluateOperationAdmission(rec.Reconcile, "stop", rec.ConfigGeneration)

		// 1. Record DesiredDisabled + admitted stop OperationID durably via CAS.
		updated, err := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			r.DesiredState = config.DesiredDisabled
			r.Reconcile = &config.ReconcileStatus{
				OperationID:           opID,
				OperationKind:         "stop",
				SupersededOperationID: adm.ExistingOperationID,
				SupersededReason:      adm.SupersessionReason,
				Phase:                 config.RebindPhaseApplying,
				LastTransitionAt:      time.Now().UTC().Format(time.RFC3339),
				LastErrorCode:         "STOP_IN_PROGRESS",
				Terminal:              true,
			}
			return nil
		})
		if err != nil {
			res.State = ServiceStateUnknown
			res.Detail = "failed to persist desired disabled state: " + err.Error()
			return nil
		}
		rec = updated

		prof := rec.Profile
		if prof == "" {
			prof = "default"
		}
		relayURL := rec.RelayURL
		if relayURL == "" {
			relayURL = agentRelayURLForProfile(prof)
		}

		var remoteErr string
		needAbsenceProof := (rec.Type == "http" && rec.LeaseID == "") || (rec.Type != "http" && rec.PublicationID == "")
		if err := validateIdentitySchemaVersion(rec); err != nil {
			remoteErr = err.Error()
		} else if err := verifyServiceIdentityOwnership(rec, keyID, relayURL); err != nil {
			remoteErr = err.Error()
		} else if needAbsenceProof && identityNeedsBinding(rec) && hasPriorPublicationEvidence(rec) {
			if migrated, merr := migrateLegacyServiceIdentity(store, rec, k, keyID, relayURL, ops); merr != nil {
				remoteErr = merr.Error()
			} else {
				rec = migrated
			}
		}

		// 2. Revoke public forwarding authority FIRST (for MCP routes AND HTTP leases),
		//    recording any remote uncertainty without skipping local shutdown.
		httpNeverPublished := rec.Type == "http" && rec.LeaseID == "" && rec.PublicURL == "" && prevDesired == config.DesiredConfigured
		var revokedHTTPIDs []string
		if remoteErr == "" && rec.Type == "http" {
			if !httpNeverPublished {
				ids, discURL, rerr := revokeAllMatchingHTTPLeases(relayURL, k, keyID, rec, ops)
				revokedHTTPIDs = ids
				if res.RetainedURL == "" && discURL != "" {
					res.RetainedURL = discURL
				}
				if rerr != nil {
					remoteErr = rerr.Error()
				}
				if len(revokedHTTPIDs) > 0 {
					clearLocalRevokedLeases(store, rec, revokedHTTPIDs)
					if reloaded, rok, rerr2 := store.Get(rec.Name); rerr2 == nil && rok {
						rec = reloaded
					}
				}
				if remoteErr == "" && res.RetainedURL != "" {
					if perr := confirmHTTPOffline(res.RetainedURL, ops); perr != nil {
						remoteErr = perr.Error()
					}
				}
			}
		} else if remoteErr == "" {
			pubID := rec.PublicationID
			if pubID == "" {
				foundID, foundURL, found, rerr := resolveRelayPublication(relayURL, k, keyID, rec, ops)
				if rerr != nil {
					remoteErr = rerr.Error()
				} else if found {
					pubID = foundID
					res.PublicationID = foundID
					if foundURL != "" {
						res.RetainedURL = foundURL
					}
					if u, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
						r.PublicationID = foundID
						if foundURL != "" {
							r.PublicURL = foundURL
						}
						return nil
					}); uerr == nil {
						rec = u
					}
				}
			}
			if pubID != "" && remoteErr == "" {
				st, body, callErr := ops.mgmtCall(relayURL, k, keyID, http.MethodPost, "/v1/agent/mcp-routes/"+pubID+"/disable")
				if callErr != nil {
					remoteErr = "relay unreachable during disable confirmation: " + callErr.Error()
				} else if st != http.StatusOK && st != http.StatusNotFound {
					remoteErr = fmt.Sprintf("relay disable returned %d: %s", st, strings.TrimSpace(string(body)))
				} else if st == http.StatusOK {
					var dis struct {
						DesiredEnabled  bool  `json:"desired_enabled"`
						StateGeneration int64 `json:"state_generation"`
						SessionLive     bool  `json:"session_live"`
					}
					if err := json.Unmarshal(body, &dis); err != nil || dis.DesiredEnabled || dis.SessionLive {
						remoteErr = "relay did not confirm session teardown"
					} else if dis.StateGeneration > 0 {
						if u, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
							r.StateGeneration = dis.StateGeneration
							return nil
						}); uerr == nil {
							rec = u
						}
					}
				}
			}
			if remoteErr == "" && res.RetainedURL != "" {
				code, err := ops.probePub(res.RetainedURL, 5*time.Second)
				if err != nil {
					remoteErr = "public route denial probe failed: " + err.Error()
				} else if code != http.StatusNotFound && code != http.StatusServiceUnavailable {
					remoteErr = fmt.Sprintf("public route still answered HTTP %d after disable", code)
				}
			}
		}

		// 3. Always stop local supervisor units once DesiredDisabled is persisted.
		localStopped := true
		var localErr string
		if rec.SystemdUnit != "" {
			ev := stopAndVerifyUnit(rec.SystemdUnit, false, ops)
			if !ev.StoppedNow {
				localStopped = false
				localErr = ev.Error
			}
		}
		if rec.BackendMode == config.BackendManaged && rec.BackendUnit != "" {
			evBe := stopAndVerifyUnit(rec.BackendUnit, false, ops)
			if !evBe.StoppedNow {
				localStopped = false
				if localErr != "" {
					localErr += "; " + evBe.Error
				} else {
					localErr = evBe.Error
				}
			}
		}

		if remoteErr == "" && httpNeverPublished {
			res.RemoteDisabled = false
			res.RemoteDisableStatus = "NEVER_PUBLISHED"
		} else if remoteErr == "" {
			res.RemoteDisabled = true
			res.RemoteDisableStatus = "CONFIRMED"
		} else {
			res.RemoteDisabled = false
			if rec.Type == "http" {
				res.RemoteDisableStatus = "REMOTE_DISABLE_UNCONFIRMED"
			} else {
				res.RemoteDisableStatus = "UNCONFIRMED"
			}
		}
		res.LocalStopped = localStopped

		externalStopped := false
		if remoteErr != "" {
			res.State = "STOP_UNCONFIRMED"
			if localStopped {
				res.Detail = "local units stopped, but remote disable unconfirmed: " + remoteErr
			} else {
				res.Detail = localErr + "; remote: " + remoteErr
			}
		} else if !localStopped {
			res.State = "STOP_UNCONFIRMED"
			res.Detail = "public route disabled, but " + localErr
		} else {
			externalStopped = true
			res.State = ServiceStateDisabled
		}

		// OCL-R11-009: Operation-bound conditional durable settlement; NEVER
		// discard persistence errors or silently claim confirmed stop if
		// durable settlement failed.
		_, settleErr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			if r.Reconcile == nil || r.Reconcile.OperationID != opID {
				return fmt.Errorf("stop operation %s ownership lost during settlement", opID)
			}
			r.Reconcile.LastTransitionAt = time.Now().UTC().Format(time.RFC3339)
			if externalStopped {
				r.Reconcile.Phase = config.RebindPhaseVerified
				r.Reconcile.LastErrorCode = "DESIRED_NOT_ENABLED"
				r.Reconcile.LastErrorDetail = ""
			} else {
				r.Reconcile.Phase = config.RebindPhaseRecoveryNeeded
				r.Reconcile.LastErrorCode = "STOP_UNCONFIRMED"
				r.Reconcile.LastErrorDetail = res.Detail
			}
			return nil
		})
		if settleErr != nil {
			res.DurableSettlementConfirmed = false
			res.Stopped = false
			res.State = "SETTLEMENT_UNCERTAIN"
			if res.Detail != "" {
				res.Detail += "; durable stop settlement failed: " + settleErr.Error()
			} else {
				res.Detail = "external shutdown succeeded, but durable stop settlement failed: " + settleErr.Error()
			}
			return nil
		}
		res.DurableSettlementConfirmed = true
		res.Stopped = externalStopped
		return nil
	})
	if lockErr != nil {
		res.LocalStopped = false
		res.Stopped = false
		res.DurableSettlementConfirmed = false
		res.State = "STOP_UNCONFIRMED"
		res.Detail = "operation lock failed: " + lockErr.Error()
	}
	return res
}

// executeCoordinatedRemoveAuthoritative owns the ENTIRE authoritative removal
// lifecycle under ONE per-service operation lock and admitted OperationID:
// remote lease revoke / MCP publication deletion + absence confirmation,
// local systemd stop/disable, phased RemovalTombstone, DeleteCAS, and
// ownership-safe cleanup (OCL-R11-004, OCL-R11-005).
func executeCoordinatedRemoveAuthoritative(
	store *config.ServiceStore,
	rec config.ServiceRecord,
	k *identity.KeyPair,
	keyID string,
	ops serviceOps,
) (string, error) {
	expectedServiceID := ""
	if rec.Identity != nil {
		expectedServiceID = rec.Identity.ServiceID
	}
	removeOpID, err := mintRuntimeInstanceID()
	if err != nil {
		return "", fmt.Errorf("service remove: mint operation id failed: %w", err)
	}
	var removedID string
	var opErr error
	lockErr := withServiceOperationLock(rec.Profile, rec.Name, func() error {
		freshRec, ok, gerr := store.Get(rec.Name)
		if gerr != nil {
			opErr = gerr
			return nil
		}
		if !ok {
			return nil
		}
		rec = freshRec
		freshID := ""
		if rec.Identity != nil {
			freshID = rec.Identity.ServiceID
		}
		if expectedServiceID != "" && freshID != expectedServiceID {
			opErr = fmt.Errorf("service %q was replaced by a different identity (%q != %q); refusing stale removal", rec.Name, freshID, expectedServiceID)
			return nil
		}
		prof := rec.Profile
		if prof == "" {
			prof = "default"
		}
		relayURL := rec.RelayURL
		if relayURL == "" {
			relayURL = agentRelayURLForProfile(prof)
		}
		if err := validateIdentitySchemaVersion(rec); err != nil {
			opErr = err
			return nil
		}
		if err := verifyServiceIdentityOwnership(rec, keyID, relayURL); err != nil {
			opErr = err
			return nil
		}
		needAbsenceProof := (rec.Type == "http" && rec.LeaseID == "") || (rec.Type != "http" && rec.PublicationID == "")
		if needAbsenceProof && identityNeedsBinding(rec) && hasPriorPublicationEvidence(rec) {
			migrated, merr := migrateLegacyServiceIdentity(store, rec, k, keyID, relayURL, ops)
			if merr != nil {
				opErr = merr
				return nil
			}
			rec = migrated
			if rec.Identity != nil {
				freshID = rec.Identity.ServiceID
			}
		}

		// OCL-R12-007: resume an already-admitted removal under its existing
		// operation identity instead of restarting from the first step.
		resumingRemoval := rec.Reconcile != nil && rec.Reconcile.OperationKind == "remove" && rec.Reconcile.Phase == config.RebindPhaseApplying && rec.Reconcile.OperationID != ""
		if resumingRemoval {
			removeOpID = rec.Reconcile.OperationID
		}
		// Admit durable removal operation BEFORE any remote or local side effect.
		adm := evaluateOperationAdmission(rec.Reconcile, "remove", rec.ConfigGeneration)
		if resumingRemoval {
			adm = OperationAdmission{Action: AdmissionRecoverExisting, ExistingOperationID: removeOpID}
		}
		admitted, aerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			r.Reconcile = &config.ReconcileStatus{
				OperationID:           removeOpID,
				OperationKind:         "remove",
				SupersededOperationID: adm.ExistingOperationID,
				SupersededReason:      adm.SupersessionReason,
				Phase:                 config.RebindPhaseApplying,
				LastTransitionAt:      time.Now().UTC().Format(time.RFC3339),
				LastErrorCode:         "REMOVAL_IN_PROGRESS",
				Terminal:              true,
			}
			return nil
		})
		if aerr != nil {
			opErr = fmt.Errorf("admit removal operation: %w", aerr)
			return nil
		}
		rec = admitted

		envPath, _ := serviceEnvPath(rec)
		tomb := RemovalTombstone{
			OperationKind:      "remove",
			Phase:              TombstoneAdmitted,
			ServiceID:          freshID,
			ServiceName:        rec.Name,
			Profile:            prof,
			RemovalOperationID: removeOpID,
			EnvPath:            envPath,
			LocalStopped:       false,
			RemoteRemoved:      false,
			CreatedAt:          time.Now().UTC().Format(time.RFC3339Nano),
		}
		tombPath, terr := writeRemovalTombstone(tomb)
		if terr != nil {
			opErr = fmt.Errorf("persist removal tombstone: %w", terr)
			return nil
		}

		// Step 1: Authoritative remote revocation/deletion + absence confirmation.
		remoteConfirmed := false
		if rec.Type == "http" {
			removedID = rec.LeaseID
			httpNeverPublished := rec.LeaseID == "" && rec.PublicURL == "" && rec.DesiredState == config.DesiredConfigured
			if !httpNeverPublished {
				revokedIDs, discURL, rerr := revokeAllMatchingHTTPLeases(relayURL, k, keyID, rec, ops)
				if rerr != nil {
					opErr = fmt.Errorf("cannot verify/revoke remote HTTP lease before removal (retryable): %w", rerr)
					return nil
				}
				checkURL := rec.PublicURL
				if checkURL == "" {
					checkURL = discURL
				}
				if checkURL != "" {
					if perr := confirmHTTPOffline(checkURL, ops); perr != nil {
						opErr = perr
						return nil
					}
				}
				clearLocalRevokedLeases(store, rec, revokedIDs)
				if reloaded, rok, _ := store.Get(rec.Name); rok {
					rec = reloaded
				}
				remoteConfirmed = true
			}
		} else {
			foundID, _, found, rerr := resolveRelayPublication(relayURL, k, keyID, rec, ops)
			if rerr != nil {
				opErr = fmt.Errorf("cannot verify remote route before removal (retryable): %w", rerr)
				return nil
			}
			if !found && rec.PublicationID != "" && !resumingRemoval {
				removedID = rec.PublicationID
				opErr = fmt.Errorf("publication %q not found under current key (stale key or wrong owner; use --forget-local to remove local state only)", rec.PublicationID)
				return nil
			}
			if !found && resumingRemoval {
				// Admitted removal whose remote delete may already have
				// succeeded: authoritative inventory under OUR key lacking the
				// route is positive absence evidence.
				removedID = rec.PublicationID
				remoteConfirmed = true
			}
			removedID = foundID
			if !found && resumingRemoval {
				removedID = rec.PublicationID
			}
			if foundID != "" {
				st, body, callErr := ops.mgmtCall(relayURL, k, keyID, http.MethodDelete, "/v1/agent/mcp-routes/"+foundID)
				if callErr != nil {
					opErr = fmt.Errorf("relay delete failed (retryable): %w", callErr)
					return nil
				}
				if st != http.StatusOK {
					opErr = fmt.Errorf("relay delete returned HTTP %d: %s", st, strings.TrimSpace(string(body)))
					return nil
				}
				if _, _, stillPresent, verr := resolveRelayPublication(relayURL, k, keyID, rec, ops); verr != nil {
					opErr = fmt.Errorf("cannot confirm remote route absence after delete: %w", verr)
					return nil
				} else if stillPresent {
					opErr = fmt.Errorf("publication %q still present in relay inventory after delete", foundID)
					return nil
				}
				remoteConfirmed = true
			}
		}

		tomb.RemoteRemoved = remoteConfirmed
		tomb.Phase = TombstoneRemoteRemoved
		if _, werr := writeRemovalTombstone(tomb); werr != nil {
			opErr = fmt.Errorf("persist REMOTE_AUTHORITY_REMOVED tombstone: %w", werr)
			return nil
		}

		opErr = finishLocalRemovalLocked(store, rec, expectedServiceID, tombPath, tomb, ops)
		return nil
	})
	if lockErr != nil {
		return removedID, fmt.Errorf("service remove operation lock failed: %w", lockErr)
	}
	return removedID, opErr
}

// executeCoordinatedForgetLocal executes an explicit local-only removal
// operation that NEVER claims RemoteRemoved=true (OCL-R11-005).
func executeCoordinatedForgetLocal(store *config.ServiceStore, rec config.ServiceRecord, ops serviceOps) error {
	expectedServiceID := ""
	if rec.Identity != nil {
		expectedServiceID = rec.Identity.ServiceID
	}
	removeOpID, err := mintRuntimeInstanceID()
	if err != nil {
		return fmt.Errorf("forget-local: mint operation id failed: %w", err)
	}
	return withServiceOperationLock(rec.Profile, rec.Name, func() error {
		freshRec, ok, gerr := store.Get(rec.Name)
		if gerr != nil {
			return gerr
		}
		if !ok {
			return nil
		}
		rec = freshRec
		freshID := ""
		if rec.Identity != nil {
			freshID = rec.Identity.ServiceID
		}
		if expectedServiceID != "" && freshID != expectedServiceID {
			return fmt.Errorf("service %q was replaced by a different identity (%q != %q); refusing stale removal", rec.Name, freshID, expectedServiceID)
		}
		prof := rec.Profile
		if prof == "" {
			prof = config.ActiveProfile()
		}
		adm := evaluateOperationAdmission(rec.Reconcile, "forget_local", rec.ConfigGeneration)
		admitted, aerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			r.Reconcile = &config.ReconcileStatus{
				OperationID:           removeOpID,
				OperationKind:         "forget_local",
				SupersededOperationID: adm.ExistingOperationID,
				SupersededReason:      adm.SupersessionReason,
				Phase:                 config.RebindPhaseApplying,
				LastTransitionAt:      time.Now().UTC().Format(time.RFC3339),
				LastErrorCode:         "FORGET_LOCAL_IN_PROGRESS",
				Terminal:              true,
			}
			return nil
		})
		if aerr != nil {
			return fmt.Errorf("admit forget_local operation: %w", aerr)
		}
		rec = admitted
		envPath, _ := serviceEnvPath(rec)
		tomb := RemovalTombstone{
			OperationKind:      "forget_local",
			Phase:              TombstoneAdmitted,
			ServiceID:          freshID,
			ServiceName:        rec.Name,
			Profile:            prof,
			RemovalOperationID: removeOpID,
			EnvPath:            envPath,
			LocalStopped:       false,
			RemoteRemoved:      false, // Explicitly false: forget-local never removes remote authority!
			CreatedAt:          time.Now().UTC().Format(time.RFC3339Nano),
		}
		tombPath, terr := writeRemovalTombstone(tomb)
		if terr != nil {
			return fmt.Errorf("persist forget_local tombstone: %w", terr)
		}
		return finishLocalRemovalLocked(store, rec, expectedServiceID, tombPath, tomb, ops)
	})
}

func finishLocalRemovalLocked(
	store *config.ServiceStore,
	freshRec config.ServiceRecord,
	expectedServiceID string,
	tombPath string,
	tomb RemovalTombstone,
	ops serviceOps,
) error {
	if freshRec.SystemdUnit != "" {
		ev := stopAndVerifyUnit(freshRec.SystemdUnit, true, ops)
		if !ev.StoppedNow || !ev.DisabledForReboot {
			return fmt.Errorf("%s", ev.Error)
		}
	}
	if freshRec.BackendMode == config.BackendManaged && freshRec.BackendUnit != "" {
		evBe := stopAndVerifyUnit(freshRec.BackendUnit, true, ops)
		if !evBe.StoppedNow || !evBe.DisabledForReboot {
			return fmt.Errorf("%s", evBe.Error)
		}
	}
	tomb.LocalStopped = true
	tomb.Phase = TombstoneLocalStopped
	if _, werr := writeRemovalTombstone(tomb); werr != nil {
		return fmt.Errorf("advance tombstone to LOCAL_RUNTIME_STOPPED: %w", werr)
	}
	if _, err := store.DeleteCAS(freshRec.Name, freshRec.Revision, expectedServiceID); err != nil {
		_ = os.Remove(tombPath)
		return err
	}
	// ONLY after DeleteCAS commits do we advance the tombstone to
	// RECORD_DELETION_COMMITTED authorizing artifact cleanup (OCL-R11-004).
	tomb.Phase = TombstoneDeletionCommitted
	if _, werr := writeRemovalTombstone(tomb); werr != nil {
		return fmt.Errorf("advance tombstone to RECORD_DELETION_COMMITTED: %w", werr)
	}
	return executeRemovalTombstoneCleanupLocked(tombPath, tomb, store)
}
