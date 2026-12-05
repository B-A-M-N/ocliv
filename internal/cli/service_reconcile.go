package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/identity"
)

type relayInventoryItem struct {
	RouteID         string  `json:"route_id"`
	Name            string  `json:"pub_name"`
	Profile         string  `json:"profile"`
	URL             *string `json:"url"`
	DesiredEnabled  bool    `json:"desired_enabled"`
	StateGeneration int64   `json:"state_generation"`
	SessionLive     bool    `json:"session_live"`
}

// resolveRelayPublication queries the authenticated relay inventory using the
// single canonical OCL-011 publication resolver.
func resolveRelayPublication(relayURL string, k *identity.KeyPair, keyID string, rec config.ServiceRecord, ops serviceOps) (pubID, pubURL string, found bool, err error) {
	res, _, fetchErr := resolveServicePublication(relayURL, k, keyID, rec.Name, &rec, ops)
	if fetchErr != nil {
		return "", "", false, fetchErr
	}
	if res.Found() {
		return res.Publication.RouteID, res.Publication.urlString(), true, nil
	}
	if res.IsPermanentConflict() {
		return "", "", false, fmt.Errorf("%s", res.ErrorString())
	}
	return "", "", false, nil
}

type relayHTTPLeaseItem struct {
	LeaseID        string `json:"lease_id"`
	Hostname       string `json:"hostname"`
	Label          string `json:"label"`
	Port           int    `json:"port"`
	AccessMode     string `json:"access_mode"`
	Status         string `json:"status"`
	Generation     int64  `json:"generation"`
	Persistent     bool   `json:"persistent,omitempty"`
	URL            string `json:"url"`
	RouteLive      bool   `json:"route_live"`
	RouteAvailable bool   `json:"route_available"`
	ExpiresAt      string `json:"lease_expires_at,omitempty"`
}

// resolveRelayHTTPLeases queries the authenticated relay HTTP lease inventory
// and returns all leases owned by the calling key that match rec (using
// canonical lowercased wire-label comparison).
func resolveRelayHTTPLeases(relayURL string, k *identity.KeyPair, keyID string, rec config.ServiceRecord, ops serviceOps) ([]relayHTTPLeaseItem, error) {
	if ops.mgmtCall == nil {
		return nil, fmt.Errorf("relay management client unavailable")
	}
	st, body, callErr := ops.mgmtCall(relayURL, k, keyID, http.MethodGet, "/v1/agent/leases")
	if callErr != nil {
		return nil, fmt.Errorf("relay lease inventory unreachable: %w", callErr)
	}
	if st != http.StatusOK {
		return nil, fmt.Errorf("relay lease inventory returned HTTP %d: %s", st, strings.TrimSpace(string(body)))
	}
	var inv struct {
		Leases []relayHTTPLeaseItem `json:"leases"`
	}
	if jerr := json.Unmarshal(body, &inv); jerr != nil {
		return nil, fmt.Errorf("invalid relay lease inventory JSON: %w", jerr)
	}
	wantLabel := canonicalHTTPLabel(rec.Name)
	var matches []relayHTTPLeaseItem
	for _, l := range inv.Leases {
		if (rec.LeaseID != "" && l.LeaseID == rec.LeaseID) ||
			(wantLabel != "" && strings.ToLower(strings.TrimSpace(l.Label)) == wantLabel) ||
			(rec.PublicURL != "" && l.URL == rec.PublicURL) {
			matches = append(matches, l)
		}
	}
	return matches, nil
}

// validateIdentitySchemaVersion rejects unsupported future identity schema versions.
func validateIdentitySchemaVersion(rec config.ServiceRecord) error {
	if rec.Identity != nil && rec.Identity.SchemaVersion > config.CurrentIdentitySchemaVersion {
		return fmt.Errorf("unsupported identity schema version %d for service %q (max supported %d)",
			rec.Identity.SchemaVersion, rec.Name, config.CurrentIdentitySchemaVersion)
	}
	return nil
}

// identityNeedsBinding reports whether rec's HostedServiceIdentity is absent,
// older than CurrentIdentitySchemaVersion, or missing any required bound field.
func identityNeedsBinding(rec config.ServiceRecord) bool {
	if rec.Identity == nil {
		return true
	}
	if rec.Identity.SchemaVersion != config.CurrentIdentitySchemaVersion {
		return true
	}
	if rec.Identity.ServiceID == "" || rec.Identity.Name != rec.Name || rec.Identity.OwnerKeyID == "" || rec.Identity.RelayID == "" {
		return true
	}
	return false
}

func hasPriorPublicationEvidence(rec config.ServiceRecord) bool {
	return rec.PublicationID != "" || rec.LeaseID != "" || rec.PublicURL != ""
}

// migrateLegacyServiceIdentity binds a durable HostedServiceIdentity onto a
// pre-remediation or incompletely bound ServiceRecord only after proving
// ownership against the authenticated relay inventory whenever prior
// publication evidence exists. Read-only status never calls this function.
func migrateLegacyServiceIdentity(store *config.ServiceStore, rec config.ServiceRecord, k *identity.KeyPair, keyID, relayURL string, ops serviceOps) (config.ServiceRecord, error) {
	if err := validateIdentitySchemaVersion(rec); err != nil {
		return rec, err
	}
	if !identityNeedsBinding(rec) {
		return rec, nil
	}
	// If an owner key or relay ID is already recorded, it must match before binding.
	if err := verifyServiceIdentityOwnership(rec, keyID, relayURL); err != nil {
		return rec, err
	}
	resolvedPubID := rec.PublicationID
	resolvedURL := rec.PublicURL
	if rec.Type == "http" {
		if hasPriorPublicationEvidence(rec) {
			matches, err := resolveRelayHTTPLeases(relayURL, k, keyID, rec, ops)
			if err != nil {
				return rec, fmt.Errorf("legacy identity migration blocked for HTTP service %q: %w", rec.Name, err)
			}
			if len(matches) == 0 {
				return rec, fmt.Errorf("legacy identity migration denied for HTTP service %q: existing lease/URL not owned by key %s", rec.Name, keyID)
			}
		}
	} else if hasPriorPublicationEvidence(rec) {
		if ops.mgmtCall == nil {
			return rec, fmt.Errorf("legacy identity migration blocked for service %q: relay client unavailable", rec.Name)
		}
		foundID, foundURL, found, rerr := resolveRelayPublication(relayURL, k, keyID, rec, ops)
		if rerr != nil {
			return rec, fmt.Errorf("legacy identity migration blocked for service %q: %w", rec.Name, rerr)
		}
		if !found {
			return rec, fmt.Errorf("legacy identity migration denied for service %q: publication %q is not owned by key %s", rec.Name, rec.PublicationID, keyID)
		}
		if resolvedPubID == "" {
			resolvedPubID = foundID
		}
		if resolvedURL == "" && foundURL != "" {
			resolvedURL = foundURL
		}
	}
	svcID := ""
	if rec.Identity != nil && rec.Identity.ServiceID != "" {
		svcID = rec.Identity.ServiceID
	} else {
		var idErr error
		svcID, idErr = config.NewServiceID()
		if idErr != nil {
			return rec, idErr
		}
	}
	migrated, err := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
		r.Identity = &config.HostedServiceIdentity{
			SchemaVersion: config.CurrentIdentitySchemaVersion,
			ServiceID:     svcID,
			Name:          r.Name,
			OwnerKeyID:    keyID,
			RelayID:       relayAuthority(relayURL),
			PublicationID: resolvedPubID,
		}
		if resolvedPubID != "" && r.PublicationID == "" {
			r.PublicationID = resolvedPubID
		}
		if resolvedURL != "" && r.PublicURL == "" {
			r.PublicURL = resolvedURL
		}
		return nil
	})
	if err != nil {
		return rec, err
	}
	return migrated, nil
}

// confirmHTTPOffline verifies public denial on /_ocliv/healthz (or probePub
// fallback in legacy mocks). ONLY 404 or 503 constitutes offline proof; 200,
// 401, 403, and 3xx all indicate a live route and fail verification.
func confirmHTTPOffline(publicURL string, ops serviceOps) error {
	if publicURL == "" {
		return nil
	}
	var code int
	var err error
	if ops.probeEdge != nil {
		code, err = ops.probeEdge(publicURL, 5*time.Second)
	} else if ops.probePub != nil {
		code, err = ops.probePub(publicURL, 5*time.Second)
	} else {
		return nil
	}
	if err != nil {
		return fmt.Errorf("public HTTP route denial probe failed: %w", err)
	}
	if code != http.StatusNotFound && code != http.StatusServiceUnavailable {
		return fmt.Errorf("public HTTP route still reachable (HTTP %d; require 404 or 503)", code)
	}
	return nil
}

// revokeAllMatchingHTTPLeases revokes rec.LeaseID (if known) AND sweeps the
// authoritative /v1/agent/leases inventory whenever LeaseID is missing or
// returned 404 (stale LeaseID), ensuring no rebound lease survives disable/remove.
func revokeAllMatchingHTTPLeases(relayURL string, k *identity.KeyPair, keyID string, rec config.ServiceRecord, ops serviceOps) (revokedIDs []string, discoveredURL string, err error) {
	if ops.mgmtCall == nil {
		return nil, "", fmt.Errorf("relay management client unavailable during HTTP lease revoke")
	}
	needSweep := rec.LeaseID == ""
	if rec.LeaseID != "" {
		st, body, callErr := ops.mgmtCall(relayURL, k, keyID, http.MethodPost, "/v1/agent/lease/"+rec.LeaseID+"/revoke")
		if callErr != nil {
			return nil, "", fmt.Errorf("relay unreachable during HTTP lease revoke: %w", callErr)
		}
		switch st {
		case http.StatusOK:
			revokedIDs = append(revokedIDs, rec.LeaseID)
		case http.StatusNotFound:
			// Stale LeaseID: DO NOT conclude success — sweep authoritative inventory!
			needSweep = true
		default:
			return nil, "", fmt.Errorf("relay HTTP lease revoke returned %d: %s", st, strings.TrimSpace(string(body)))
		}
	}
	if needSweep {
		matches, lerr := resolveRelayHTTPLeases(relayURL, k, keyID, rec, ops)
		if lerr != nil {
			return revokedIDs, discoveredURL, fmt.Errorf("cannot resolve remote HTTP lease for disable: %w", lerr)
		}
		for _, m := range matches {
			if m.Status == "ACTIVE" || m.Status == "RECONNECTING" || m.RouteLive {
				if discoveredURL == "" && m.URL != "" {
					discoveredURL = m.URL
				}
				st, body, callErr := ops.mgmtCall(relayURL, k, keyID, http.MethodPost, "/v1/agent/lease/"+m.LeaseID+"/revoke")
				if callErr != nil {
					return revokedIDs, discoveredURL, fmt.Errorf("relay unreachable during HTTP lease revoke: %w", callErr)
				}
				if st != http.StatusOK && st != http.StatusNotFound {
					return revokedIDs, discoveredURL, fmt.Errorf("relay HTTP lease revoke returned %d: %s", st, strings.TrimSpace(string(body)))
				}
				revokedIDs = append(revokedIDs, m.LeaseID)
			}
		}
	}
	return revokedIDs, discoveredURL, nil
}

// clearLocalRevokedLeases removes confirmed-revoked HTTP lease IDs from both
// ServiceRecord.LeaseID and the agent LeaseStore while preserving permanent
// service identity and stable PublicURL so subsequent `start` allocates cleanly.
func clearLocalRevokedLeases(store *config.ServiceStore, rec config.ServiceRecord, revokedIDs []string) {
	_, _ = store.UpdateCAS(rec.Name, 0, func(r *config.ServiceRecord) error {
		r.LeaseID = ""
		return nil
	})
	prof := rec.Profile
	if prof == "" {
		prof = "default"
	}
	if dir, err := config.DataDirForProfile(prof); err == nil {
		if ls, lerr := config.OpenLeaseStore(dir); lerr == nil {
			seen := map[string]bool{}
			if rec.LeaseID != "" {
				seen[rec.LeaseID] = true
				_ = ls.Remove(rec.LeaseID)
			}
			for _, id := range revokedIDs {
				if id != "" && !seen[id] {
					seen[id] = true
					_ = ls.Remove(id)
				}
			}
		}
	}
}

// 1. Persist DesiredDisabled locally.
// 2. Disable public forwarding on the relay FIRST (desired_enabled=0, close lease, evict session).
// 3. Confirm public route admission is denied (404/503).
// 4. Stop local supervisor units (publisher + managed backend if any).
// All serialized inside the canonical cross-process operation coordinator
// (OCL-R10-008).
func stopServiceAuthoritatively(store *config.ServiceStore, rec config.ServiceRecord, k *identity.KeyPair, keyID string, ops serviceOps) serviceStopResult {
	return executeCoordinatedStop(store, rec, k, keyID, ops)
}

func stopAndCleanupLocalService(store *config.ServiceStore, rec config.ServiceRecord, ops serviceOps) error {
	return executeCoordinatedForgetLocal(store, rec, ops)
}

func forgetLocalService(store *config.ServiceStore, rec config.ServiceRecord, ops serviceOps) error {
	fmt.Fprintf(os.Stderr, "warning: --forget-local deletes local service %q without verifying or removing remote relay publication %q\n", rec.Name, rec.PublicationID)
	return executeCoordinatedForgetLocal(store, rec, ops)
}

// removeServiceAuthoritatively delegates the ENTIRE authoritative removal
// lifecycle (remote revocation/deletion + absence confirmation + local unit
// stop/disable + phased RemovalTombstone + DeleteCAS + ownership-safe cleanup)
// to the canonical operation coordinator (OCL-R11-005).
func removeServiceAuthoritatively(store *config.ServiceStore, rec config.ServiceRecord, k *identity.KeyPair, keyID string, ops serviceOps) (string, error) {
	return executeCoordinatedRemoveAuthoritative(store, rec, k, keyID, ops)
}

// reconcileBackoff computes bounded exponential backoff (5s base, capped at 5m)
// with deterministic bounded jitter (up to +20%).
func reconcileBackoff(attempt uint32, jitterSeed int64) time.Duration {
	shift := attempt
	if shift > 6 {
		shift = 6
	}
	d := (5 * time.Second) << shift
	if d > 5*time.Minute {
		d = 5 * time.Minute
	}
	if jitterSeed < 0 {
		jitterSeed = -jitterSeed
	}
	jitter := time.Duration(jitterSeed % int64(d/5+1))
	return d + jitter
}

var serviceTransitions struct {
	mu sync.Mutex
	m  map[string]*sync.Mutex
}

func serviceFence(name string) *sync.Mutex {
	serviceTransitions.mu.Lock()
	defer serviceTransitions.mu.Unlock()
	if serviceTransitions.m == nil {
		serviceTransitions.m = map[string]*sync.Mutex{}
	}
	l, ok := serviceTransitions.m[name]
	if !ok {
		l = &sync.Mutex{}
		serviceTransitions.m[name] = l
	}
	return l
}

func classifyFailureLayer(rep ServiceStatusReport) (layer, classification, code string) {
	if rep.State == ServiceStateRevoked || rep.RelayState == "REVOKED" ||
		rep.Layers.Authorization == "revoked" || rep.Layers.Authorization == "forbidden" ||
		strings.Contains(strings.ToLower(rep.LastFailure), "ownership") ||
		strings.Contains(strings.ToLower(rep.LastFailure), "unauthorized") {
		return "authorization", "terminal", "TERMINAL_REVOKED_OR_AUTH"
	}
	if rep.Layers.Publication == "host_mismatch" || rep.RelayState == "HOST_MISMATCH" ||
		strings.Contains(rep.IngressDetail, "HOST_MISMATCH") {
		return "publication", "terminal", "TERMINAL_HOST_MISMATCH"
	}
	if rep.Layers.Publication == "ambiguous" || rep.RelayState == "ambiguous" {
		return "publication", "terminal", "TERMINAL_AMBIGUOUS_PUBLICATION"
	}
	if rep.Layers.Publication == "incompatible" || rep.RelayState == "PROFILE_MISMATCH" {
		return "publication", "terminal", "TERMINAL_BINDING_INCOMPATIBLE"
	}
	if !rep.BackendAvailable {
		return "backend", "retryable", "BACKEND_UNAVAILABLE"
	}
	if rep.ProcessState != "active" {
		return "process", "retryable", "PROCESS_NOT_ACTIVE"
	}
	if rep.Layers.Edge == "tls_error" {
		return "edge", "retryable", "EDGE_TLS_ERROR"
	}
	if rep.Layers.Edge == "unreachable" {
		return "edge", "retryable", "EDGE_UNREACHABLE"
	}
	if rep.Layers.Agent == "disconnected" {
		return "agent", "retryable", "AGENT_DISCONNECTED"
	}
	if rep.Layers.Lease == "offline" || rep.Layers.Lease == "expired" || rep.Layers.Lease == "stale" || rep.Layers.Lease == "unknown" {
		return "lease", "retryable", "LEASE_OFFLINE"
	}
	return "publication", "retryable", "TRANSIENT_NOT_SERVING"
}

// repairServicePublicationBinding atomically repairs a missing or stale local
// PublicationID/PublicURL binding when the canonical resolver identifies a
// uniquely compatible publication, and consolidates any redundant route-ID-named
// stub record's ProviderBindings without interrupting a live tunnel.
func repairServicePublicationBinding(store *config.ServiceStore, rec config.ServiceRecord, relayURL string, k *identity.KeyPair, keyID string, ops serviceOps) (config.ServiceRecord, bool, error) {
	if rec.Type != "mcp" || ops.mgmtCall == nil {
		return rec, false, nil
	}
	res, _, err := resolveServicePublication(relayURL, k, keyID, rec.Name, &rec, ops)
	if err != nil || !res.Found() {
		return rec, false, nil
	}
	pub := res.Publication
	pubURL := pub.urlString()
	leaseID := pub.leaseIDString()

	// Check for a redundant route-ID-named stub record (e.g. created by an
	// earlier `ocliv connect google <route_id>` call) whose ProviderBindings
	// must be preserved before cleanup.
	var stubRec *config.ServiceRecord
	if pub.RouteID != "" && pub.RouteID != rec.Name {
		if s, ok, gerr := store.Get(pub.RouteID); gerr == nil && ok {
			stubRec = &s
		}
	}

	needsStubMerge := stubRec != nil && len(stubRec.ProviderBindings) > 0
	needsRepair := res.NeedsBindingRepair(rec.PublicationID, rec.PublicURL) ||
		(rec.Identity != nil && rec.Identity.PublicationID != pub.RouteID) ||
		(leaseID != "" && rec.LeaseID == "") ||
		needsStubMerge
	if !needsRepair {
		return rec, false, nil
	}

	updated, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
		r.PublicationID = pub.RouteID
		if r.Identity != nil {
			r.Identity.PublicationID = pub.RouteID
		}
		if pubURL != "" {
			r.PublicURL = pubURL
		}
		if leaseID != "" && r.LeaseID == "" {
			r.LeaseID = leaseID
		}
		if stubRec != nil && len(stubRec.ProviderBindings) > 0 {
			if r.ProviderBindings == nil {
				r.ProviderBindings = map[string]config.ProviderBinding{}
			}
			for provider, binding := range stubRec.ProviderBindings {
				if _, exists := r.ProviderBindings[provider]; !exists {
					r.ProviderBindings[provider] = binding
				}
			}
		}
		if res.PreviousBindingID != "" && res.PreviousBindingID != pub.RouteID {
			r.LastRecoveryAction = fmt.Sprintf("repaired stale binding %s -> %s", res.PreviousBindingID, pub.RouteID)
		} else if rec.PublicationID == "" {
			r.LastRecoveryAction = fmt.Sprintf("bound publication %s", pub.RouteID)
		}
		return nil
	})
	if uerr != nil {
		return rec, false, uerr
	}

	// Only remove the redundant route-ID stub after the canonical record's
	// CAS update has durably committed and only if the stub has no independent
	// supervision or local backend ownership.
	if stubRec != nil &&
		stubRec.SystemdUnit == "" &&
		stubRec.BackendUnit == "" &&
		stubRec.LocalURL == "" &&
		len(stubRec.StdioCmd) == 0 &&
		(stubRec.PublicationID == "" || stubRec.PublicationID == pub.RouteID) {
		_, _ = store.Delete(stubRec.Name)
	}
	return updated, true, nil
}

// reconcileServiceOnce reconciles a single service's runtime state against its
// persisted DesiredState under CAS discipline and a per-service transition fence.
// It never restarts disabled or revoked services, never reapproves OAuth grants,
// triggers the narrowest safe recovery per failing layer, and stops the unit
// if a concurrent disable committed during restart.
func reconcileServiceOnce(store *config.ServiceStore, name string, k *identity.KeyPair, keyID string, ops serviceOps, now time.Time) (ServiceStatusReport, error) {
	fence := serviceFence(name)
	fence.Lock()
	defer fence.Unlock()

	rec, ok, err := store.Get(name)
	if err != nil || !ok {
		return ServiceStatusReport{}, fmt.Errorf("unknown service %q", name)
	}
	prevGoodGen := int64(0)
	prevGoodURL := rec.PublicURL
	if rec.Reconcile != nil {
		prevGoodGen = rec.Reconcile.LastGoodGeneration
		if rec.Reconcile.LastVerifiedPublicURL != "" {
			prevGoodURL = rec.Reconcile.LastVerifiedPublicURL
		}
	}

	relayURL := rec.RelayURL
	if relayURL == "" {
		prof := rec.Profile
		if prof == "" {
			prof = "default"
		}
		relayURL = agentRelayURLForProfile(prof)
	}
	if oerr := verifyServiceIdentityOwnership(rec, keyID, relayURL); oerr != nil {
		rep := ServiceStatusReport{
			Name:        rec.Name,
			State:       ServiceStateRevoked,
			Health:      HealthBlocked,
			LastFailure: oerr.Error(),
		}
		_, _ = store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			r.LastFailure = oerr.Error()
			r.Reconcile = &config.ReconcileStatus{
				ObservedGeneration:    r.StateGeneration,
				LastGoodGeneration:    prevGoodGen,
				LastTransitionAt:      now.UTC().Format(time.RFC3339),
				FailureLayer:          "authorization",
				ErrorClassification:   "terminal",
				LastErrorCode:         "TERMINAL_OWNERSHIP_MISMATCH",
				LastErrorDetail:       oerr.Error(),
				LastVerifiedPublicURL: prevGoodURL,
				Terminal:              true,
			}
			return nil
		})
		return rep, nil
	}

	// OCL-R11-003: Retry any committed pending removal tombstones for this
	// profile under each service's operation lock (never touching live services).
	_ = reconcilePendingRemovalTombstones(rec.Profile, store)

	// OCL-R11-001: Operation-kind-aware interrupted-operation recovery BEFORE
	// generic desired-state reconciliation so an interrupted DesiredStarting
	// startup (or interrupted stop/remove) is recovered cleanly instead of
	// being erased by DESIRED_NOT_ENABLED.
	if handled, recRep, recErr := recoverInterruptedOperation(store, rec, k, keyID, relayURL, ops, now); handled {
		return recRep, recErr
	}

	if repaired, didRepair, rerr := repairServicePublicationBinding(store, rec, relayURL, k, keyID, ops); rerr != nil {
		return ServiceStatusReport{}, rerr
	} else if didRepair {
		rec = repaired
	}

	rep := inspectServiceStatus(rec, k, keyID, ops)
	if rec.DesiredState != config.DesiredEnabled {
		if _, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			r.Reconcile = &config.ReconcileStatus{
				ObservedGeneration:    rep.StateGeneration,
				LastGoodGeneration:    prevGoodGen,
				LastTransitionAt:      now.UTC().Format(time.RFC3339),
				ErrorClassification:   "terminal",
				LastErrorCode:         "DESIRED_NOT_ENABLED",
				LastConfirmedStage:    rep.VerificationLevel,
				LastVerifiedPublicURL: prevGoodURL,
				Terminal:              true,
			}
			return nil
		}); uerr != nil {
			return rep, uerr
		}
		return rep, nil
	}

	layer, classification, errCode := classifyFailureLayer(rep)

	// Terminal fence: never restart or reauthorize revoked/auth-failed services.
	if classification == "terminal" {
		if _, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			r.Reconcile = &config.ReconcileStatus{
				ObservedGeneration:    rep.StateGeneration,
				LastGoodGeneration:    prevGoodGen,
				LastTransitionAt:      now.UTC().Format(time.RFC3339),
				FailureLayer:          layer,
				ErrorClassification:   "terminal",
				LastErrorCode:         errCode,
				LastErrorDetail:       rep.LastFailure,
				LastConfirmedStage:    rep.VerificationLevel,
				LastVerifiedPublicURL: prevGoodURL,
				Terminal:              true,
			}
			return nil
		}); uerr != nil {
			return rep, uerr
		}
		return rep, nil
	}

	// Settle SERVING state: either no config change is pending, or a prior
	// config-rebind operation for this EXACT ConfigGeneration is in
	// RebindPhaseAwaitingProof OR in INSPECT_ONLY evidence-recovery mode
	// (e.g. PROOF_DEADLINE_EXPIRED or APPLYING_OUTCOME_UNCERTAIN, OCL-R10-001).
	rebindAwaitingProof := rec.ConfigGeneration > rec.AppliedConfigGeneration &&
		rec.Reconcile != nil &&
		rec.Reconcile.PendingRebindGeneration == rec.ConfigGeneration &&
		(rec.Reconcile.Phase == config.RebindPhaseAwaitingProof ||
			(rec.Reconcile.Phase == config.RebindPhaseRecoveryNeeded &&
				(rec.Reconcile.Disposition == config.RecoveryInspectOnly ||
					rec.Reconcile.Disposition == config.RecoveryManual ||
					rec.Reconcile.LastErrorCode == "PROOF_DEADLINE_EXPIRED")) ||
			rec.Reconcile.LastErrorCode == "CONFIG_REBIND_PENDING_READY" ||
			rec.Reconcile.LastErrorCode == "CONFIG_GENERATION_UNVERIFIED")
	if rep.State == ServiceStateServing && (rec.ConfigGeneration <= rec.AppliedConfigGeneration || rebindAwaitingProof) {
		targetGen := rec.AppliedConfigGeneration
		if targetGen <= 0 {
			targetGen = rec.ConfigGeneration
			if targetGen <= 0 {
				targetGen = 1
			}
		}
		expectedOpID := ""
		awaitingAnyOp := rebindAwaitingProof ||
			(rec.Reconcile != nil && (rec.Reconcile.Phase == config.RebindPhaseAwaitingProof ||
				(rec.Reconcile.Phase == config.RebindPhaseRecoveryNeeded && rec.Reconcile.Disposition == config.RecoveryInspectOnly)))
		if rebindAwaitingProof {
			targetGen = rec.ConfigGeneration
		}
		if awaitingAnyOp && rec.Reconcile != nil {
			expectedOpID = rec.Reconcile.OperationID
			// OCL-R9-009 / OCL-R10-001 / OCL-R11-008: Enforce bounded proof
			// deadline across ALL admitted operations awaiting runtime proof
			// (config rebind, start, AND same-generation restart).
			if rec.Reconcile.ProofDeadline != "" && rep.ObservedConfigGeneration != targetGen {
				if dl, perr := time.Parse(time.RFC3339, rec.Reconcile.ProofDeadline); perr == nil && now.After(dl) {
					if _, uerr := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
						if r.Reconcile == nil {
							r.Reconcile = &config.ReconcileStatus{}
						}
						r.Reconcile.Phase = config.RebindPhaseRecoveryNeeded
						r.Reconcile.Disposition = config.RecoveryInspectOnly
						r.Reconcile.LastTransitionAt = now.UTC().Format(time.RFC3339)
						if r.Reconcile.FailureLayer == "" {
							r.Reconcile.FailureLayer = "runtime_evidence"
						}
						r.Reconcile.ErrorClassification = "transient"
						r.Reconcile.LastErrorCode = "PROOF_DEADLINE_EXPIRED"
						r.Reconcile.LastErrorDetail = fmt.Sprintf("runtime configuration proof for generation %d did not arrive before deadline %s; transport remains serving (inspect-only recovery)", targetGen, rec.Reconcile.ProofDeadline)
						r.Reconcile.LastConfirmedStage = "SERVING_UNVERIFIED_CONFIG"
						return nil
					}); uerr != nil {
						return rep, uerr
					}
					return rep, nil
				}
			}
		}
		// OCL-R11-010: For steady-state already-VERIFIED serving services with
		// verified current runtime and no pending operation, record ordinary
		// health/discovery observations via recordServiceObservationCAS without
		// rewriting completed operation metadata.
		steadyVerified := !awaitingAnyOp &&
			rec.ConfigGeneration <= rec.AppliedConfigGeneration &&
			rep.CurrentRuntimeVerified &&
			rec.Reconcile != nil &&
			rec.Reconcile.Phase == config.RebindPhaseVerified
		if steadyVerified {
			if _, uerr := recordServiceObservationCAS(store, rec.Name, rec.Revision, rep); uerr != nil {
				return rep, uerr
			}
			return rep, nil
		}
		if _, uerr := settleServiceReadinessForOpCAS(store, rec.Name, rec.Revision, expectedOpID, targetGen, rep, prevGoodGen, prevGoodURL, now); uerr != nil {
			return rep, uerr
		}
		return rep, nil
	}

	// Check bounded backoff before entering ANY recovery or config-rebind
	// branch that performs a restart (OCL-REL-002).
	if rec.Reconcile != nil && rec.Reconcile.NextRetryAt != "" {
		if nextAt, perr := time.Parse(time.RFC3339, rec.Reconcile.NextRetryAt); perr == nil && now.Before(nextAt) {
			return rep, nil
		}
	}

	var attempt uint32
	if rec.Reconcile != nil {
		attempt = rec.Reconcile.Attempt
	}

	// Pending mutable target config change: delegate to the canonical
	// cross-process operation coordinator (OCL-R7-001..003).
	if rec.ConfigGeneration > rec.AppliedConfigGeneration && rec.SystemdUnit != "" {
		_, rebindErr := executeCoordinatedRebind(store, name, rep, prevGoodGen, prevGoodURL, ops, now)
		return rep, rebindErr
	}

	errDetail := rep.LastFailure
	if errDetail == "" {
		if layer == "backend" {
			errDetail = rep.BackendDetail
		} else {
			errDetail = rep.IngressDetail
		}
	}

	// Narrowest safe recovery by failing layer via canonical operation coordinator (OCL-R7-001, OCL-R7-004, OCL-R10-010).
	if err := executeCoordinatedRecovery(store, rec, k, keyID, layer, classification, errCode, errDetail, rep, prevGoodGen, prevGoodURL, attempt, ops, now); err != nil {
		return rep, err
	}
	return rep, nil
}

var activeReconcilers struct {
	mu sync.Mutex
	m  map[string]bool
}

// runServiceReconcilerLoop runs an initial reconciliation pass and periodic
// bounded passes until ctx is canceled, guaranteeing at most one active
// reconciler per service name in this process.
func runServiceReconcilerLoop(ctx context.Context, store *config.ServiceStore, name string, k *identity.KeyPair, keyID string, ops serviceOps, interval time.Duration) error {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	activeReconcilers.mu.Lock()
	if activeReconcilers.m == nil {
		activeReconcilers.m = map[string]bool{}
	}
	if activeReconcilers.m[name] {
		activeReconcilers.mu.Unlock()
		return fmt.Errorf("reconciler already active for service %q", name)
	}
	activeReconcilers.m[name] = true
	activeReconcilers.mu.Unlock()
	defer func() {
		activeReconcilers.mu.Lock()
		delete(activeReconcilers.m, name)
		activeReconcilers.mu.Unlock()
	}()

	runPass := func() {
		rep, err := reconcileServiceOnce(store, name, k, keyID, ops, time.Now())
		if err != nil && strings.Contains(err.Error(), "concurrent modification") {
			// Reload freshly on CAS conflict.
			rep, _ = reconcileServiceOnce(store, name, k, keyID, ops, time.Now())
		}
		_ = rep
	}
	runPass()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			runPass()
		}
	}
}
