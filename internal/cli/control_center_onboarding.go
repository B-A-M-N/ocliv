package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/apperr"
	"github.com/B-A-M-N/ocliv/internal/config"
)

// OnboardingStageView represents one stage in the guided end-user journey
// (OCL-R14-015, OCL-R15-015..017): Install -> Configure -> Enroll -> Publish -> Connect -> Maintain.
type OnboardingStageView struct {
	ID                string `json:"id"`
	Title             string `json:"title"`
	Status            string `json:"status"` // "complete" | "current" | "pending" | "blocked"
	Detail            string `json:"detail"`
	ActionLabel       string `json:"action_label,omitempty"`
	ActionAPI         string `json:"action_api,omitempty"`
	CLICommand        string `json:"cli_command,omitempty"`
	RequiresElevation bool   `json:"requires_elevation,omitempty"`
}

// ServiceRecoveryResult reports the structured canonical recovery disposition
// for one service (OCL-R16-017, OCL-R17-007).
type ServiceRecoveryResult struct {
	ServiceID   string `json:"service_id,omitempty"`
	ServiceName string `json:"service_name"`
	OperationID string `json:"operation_id,omitempty"`
	Disposition string `json:"disposition"` // "recovered" | "removed" | "superseded" | "awaiting_proof" | "inspect_only" | "no_op" | "failed"
	Changed     bool   `json:"changed"`
	Verified    bool   `json:"verified"`
	Detail      string `json:"detail"`
}

// OnboardingStatusResponse describes the operator's current position in the
// guided workflow and the exact next transition action (OCL-R14-015, OCL-R15-016, OCL-R16-018).
type OnboardingStatusResponse struct {
	CurrentStage       string                `json:"current_stage"`
	Stages             []OnboardingStageView `json:"stages"`
	RelayURL           string                `json:"relay_url,omitempty"`
	Enrolled           bool                  `json:"enrolled"`
	ServiceCount       int                   `json:"service_count"`
	ActiveServiceCount int                   `json:"active_service_count"`
	ConnectedClients   int                   `json:"connected_clients"`
	NeedsRecoveryCount int                   `json:"needs_recovery_count"`
	SetupBlocker       string                `json:"setup_blocker,omitempty"`
}

func serviceHasAuthorizedClient(s config.ServiceRecord) bool {
	for _, p := range s.ProviderBindings {
		st := strings.ToLower(strings.TrimSpace(p.Status))
		stage := strings.ToUpper(strings.TrimSpace(p.Stage))
		if st == "active" && (stage == "AUTH_TESTED" || stage == "MCP_TESTED" || stage == "PROVIDER_LINKED") {
			return true
		}
	}
	return false
}

func (cc *controlCenterServer) buildOnboardingStatus(store *config.ServiceStore) OnboardingStatusResponse {
	bi := GetBuildInfo()
	setupSt, hasSetup := loadSetupState()
	id := cc.identitySnapshot()
	ccKey := id.Key
	ccKeyID := id.KeyID
	ccRelayURL := id.RelayURL

	enrolled := ccKey != nil && ccKeyID != ""
	svcs, _ := store.List()
	svcCount := len(svcs)
	activePublishedCount := 0
	connectedClients := 0
	needsRecoveryCount := 0
	firstSvcName := ""

	for _, s := range svcs {
		if firstSvcName == "" {
			firstSvcName = s.Name
		}
		// OCL-R16-018: Use canonical current runtime & publication inspection
		// rather than equating historical persisted generation/phase with live
		// publication readiness.
		rk, rKeyID := ccKey, ccKeyID
		if s.Profile != "" && s.Profile != config.ActiveProfile() {
			if pk, pkID, kerr := loadKeyForProfile(s.Profile); kerr == nil {
				rk, rKeyID = pk, pkID
			}
		}
		liveServing := false
		if s.DesiredState == config.DesiredEnabled && strings.TrimSpace(s.PublicURL) != "" {
			if cc.ops.mgmtCall != nil || cc.ops.systemctl != nil {
				rep := inspectServiceStatus(s, rk, rKeyID, cc.ops)
				liveServing = rep.State == ServiceStateServing && rep.CurrentRuntimeVerified
			}
		}
		if liveServing {
			activePublishedCount++
			if serviceHasAuthorizedClient(s) {
				connectedClients++
			}
		}
		if s.DesiredState == config.DesiredEnabled && s.Reconcile != nil &&
			(s.Reconcile.Phase == config.RebindPhaseRecoveryNeeded || s.Reconcile.Phase == config.RebindPhaseApplying) {
			needsRecoveryCount++
		}
	}

	configured := false
	if hasSetup && setupSt.CompletedStage == stageComplete && strings.TrimSpace(setupSt.Blocker) == "" {
		configured = true
	} else if enrolled && strings.TrimSpace(ccRelayURL) != "" && strings.TrimSpace(setupSt.Blocker) == "" {
		configured = true
	}

	stages := []OnboardingStageView{
		{
			ID:     "install",
			Title:  "Install",
			Status: "complete",
			Detail: fmt.Sprintf("Ocliv v%s (%s, schema V%d) installed", bi.Version, bi.BuildCommit, bi.StoreSchemaVersion),
		},
		{
			ID:                "configure",
			Title:             "Configure",
			Status:            "pending",
			Detail:            "Resolve relay topology and credentials through the canonical setup planner (elevated local permissions required for system relay installation)",
			ActionLabel:       "Run Relay Setup (Elevated)",
			CLICommand:        "sudo ocliv setup",
			RequiresElevation: true,
		},
		{
			ID:          "enroll",
			Title:       "Enroll",
			Status:      "pending",
			Detail:      "Enroll this publisher into your relay with Ed25519 identity",
			ActionLabel: "Enroll Publisher",
			ActionAPI:   "POST /api/onboarding/enroll",
			CLICommand:  "ocliv login --relay <relay-url>",
		},
		{
			ID:          "publish",
			Title:       "Publish",
			Status:      "pending",
			Detail:      "Configure and start your first service to obtain a runtime-verified HTTPS URL",
			ActionLabel: "Publish First Service",
			ActionAPI:   "POST /api/services",
			CLICommand:  "ocliv service add --name my-mcp --port 3000 --type mcp",
		},
		{
			ID:          "connect",
			Title:       "Connect",
			Status:      "pending",
			Detail:      "Establish an authorized external client connection (OAuth + MCP)",
			ActionLabel: "Get Client Connection Guide",
			ActionAPI:   "POST /api/onboarding/connect-guide",
			CLICommand:  "ocliv service clients " + firstSvcName,
		},
		{
			ID:          "maintain",
			Title:       "Maintain",
			Status:      "pending",
			Detail:      "Monitor health, rotate credentials, and recover interrupted operations",
			ActionLabel: "Check Updates & Recover",
			ActionAPI:   "POST /api/onboarding/recover",
			CLICommand:  "ocliv doctor",
		},
	}

	if configured {
		stages[1].Status = "complete"
		if setupSt.Hostname != "" {
			stages[1].Detail = fmt.Sprintf("Configured for %s (%s edge)", setupSt.Hostname, setupSt.EdgeMode)
		} else {
			stages[1].Detail = fmt.Sprintf("Configured for relay %s", ccRelayURL)
		}
	} else if hasSetup && strings.TrimSpace(setupSt.Blocker) != "" {
		stages[1].Status = "blocked"
		stages[1].Detail = "Setup blocked: " + setupSt.Blocker
	}

	if enrolled {
		stages[2].Status = "complete"
		stages[2].Detail = fmt.Sprintf("Enrolled as %s on %s", ccKeyID, ccRelayURL)
	}

	if activePublishedCount > 0 {
		stages[3].Status = "complete"
		stages[3].Detail = fmt.Sprintf("%d active runtime-verified publication(s) serving", activePublishedCount)
	} else if svcCount > 0 {
		stages[3].Detail = fmt.Sprintf("%d service(s) configured locally; start and verify live publication runtime to complete", svcCount)
	}

	if connectedClients > 0 {
		stages[4].Status = "complete"
		stages[4].Detail = fmt.Sprintf("%d authorized external client connection(s) verified on live publication", connectedClients)
		stages[5].Status = "current"
	} else if activePublishedCount > 0 {
		stages[4].Detail = "Publication serving; complete OAuth authorization for your first client"
	}

	if needsRecoveryCount > 0 {
		stages[5].Status = "blocked"
		stages[5].Detail = fmt.Sprintf("%d service(s) require operation recovery", needsRecoveryCount)
	}

	current := "maintain"
	for i := range stages {
		if stages[i].Status == "blocked" {
			current = stages[i].ID
			break
		}
		if stages[i].Status == "pending" {
			stages[i].Status = "current"
			current = stages[i].ID
			break
		}
	}

	return OnboardingStatusResponse{
		CurrentStage:       current,
		Stages:             stages,
		RelayURL:           ccRelayURL,
		Enrolled:           enrolled,
		ServiceCount:       svcCount,
		ActiveServiceCount: activePublishedCount,
		ConnectedClients:   connectedClients,
		NeedsRecoveryCount: needsRecoveryCount,
		SetupBlocker:       setupSt.Blocker,
	}
}

// handleOnboardingEnroll exposes a narrow, serialized adapter to the canonical
// `ocliv login` enrollment authority (OCL-R15-017, OCL-R16-019), explicitly
// bound to the active profile and propagating identity-reload errors.
func (cc *controlCenterServer) handleOnboardingEnroll(w http.ResponseWriter, r *http.Request, store *config.ServiceStore) {
	var req struct {
		RelayURL       string `json:"relay_url"`
		EnrollmentCode string `json:"enrollment_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	relayURL := strings.TrimSpace(req.RelayURL)
	code := strings.TrimSpace(req.EnrollmentCode)
	if relayURL == "" || code == "" {
		writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "relay_url and enrollment_code are required"})
		return
	}
	profile := config.ActiveProfile()
	tmpFile, err := os.CreateTemp("", ".ocliv-enroll-*")
	if err != nil {
		writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "prepare enrollment code failed"})
		return
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "chmod enrollment code file failed"})
		return
	}
	if _, err := tmpFile.WriteString(code + "\n"); err != nil {
		_ = tmpFile.Close()
		writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "write enrollment code failed"})
		return
	}
	_ = tmpFile.Close()

	// Serialize identity transition against concurrent Control Center operations.
	cc.mu.Lock()
	loginArgs := []string{"--relay", relayURL, "--code-file", tmpPath}
	if profile != "" && profile != "default" {
		loginArgs = append(loginArgs, "--profile", profile)
	}
	rc := cmdLogin(loginArgs)
	if rc != apperr.ExitOK {
		cc.mu.Unlock()
		_ = cc.audit("onboarding_enroll", relayURL, "failed")
		writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("enrollment failed (exit %d); verify relay URL and one-time code", rc)})
		return
	}
	k, keyID, kerr := loadKeyForProfile(profile)
	if kerr != nil || k == nil || keyID == "" {
		cc.mu.Unlock()
		_ = cc.audit("onboarding_enroll", relayURL, "reload_failed")
		writeCCJSON(w, http.StatusInternalServerError, map[string]string{
			"error": fmt.Sprintf("enrollment succeeded, but Control Center failed to reload enrolled identity for profile %q: %v", profile, kerr),
		})
		return
	}
	cc.key = k
	cc.keyID = keyID
	cc.relayURL = relayURL
	cc.identityRev++
	cc.mu.Unlock()

	_ = cc.audit("onboarding_enroll", relayURL, "ok")
	writeCCJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"key_id":     keyID,
		"relay_url":  relayURL,
		"onboarding": cc.buildOnboardingStatus(store),
	})
}

// handleOnboardingRecover invokes the canonical operation-kind-aware reconciler
// (`reconcileServiceOnce`) for services with active or recovery-needed
// operations and returns structured per-service dispositions (OCL-R16-017).
func (cc *controlCenterServer) handleOnboardingRecover(w http.ResponseWriter, r *http.Request, store *config.ServiceStore) {
	svcs, err := store.List()
	if err != nil {
		writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	id := cc.identitySnapshot()
	ccKey := id.Key
	ccKeyID := id.KeyID

	recovered := 0
	var results []ServiceRecoveryResult
	var errs []string
	for _, s := range svcs {
		if s.Reconcile == nil {
			continue
		}
		beforePhase := s.Reconcile.Phase
		beforeOpKind := s.Reconcile.OperationKind
		if beforePhase != config.RebindPhaseApplying && beforePhase != config.RebindPhaseRecoveryNeeded && beforePhase != config.RebindPhaseAwaitingProof {
			continue
		}
		svcID := ""
		if s.Identity != nil {
			svcID = s.Identity.ServiceID
		}
		opID := s.Reconcile.OperationID
		rk, rKeyID := ccKey, ccKeyID
		if s.Profile != "" && s.Profile != config.ActiveProfile() {
			if pk, pkID, kerr := loadKeyForProfile(s.Profile); kerr == nil {
				rk, rKeyID = pk, pkID
			}
		}
		rep, rerr := reconcileServiceOnce(store, s.Name, rk, rKeyID, cc.ops, time.Now().UTC())
		after, aok, gerr := store.Get(s.Name)
		res := ServiceRecoveryResult{
			ServiceID:   svcID,
			ServiceName: s.Name,
			OperationID: opID,
			Verified:    rep.CurrentRuntimeVerified,
		}
		switch {
		case rerr != nil:
			res.Disposition = "failed"
			res.Verified = false
			res.Detail = rerr.Error()
			errs = append(errs, fmt.Sprintf("%s: %v", s.Name, rerr))
		case gerr != nil:
			// OCL-R17-007: Never silently ignore post-reconcile store read errors.
			res.Disposition = "failed"
			res.Verified = false
			res.Detail = fmt.Sprintf("post-reconcile store read failed: %v", gerr)
			errs = append(errs, fmt.Sprintf("%s: %s", s.Name, res.Detail))
		case !aok:
			// OCL-R17-007: Distinguish expected removal from unexpected disappearance;
			// never report a missing record as "recovered" + Verified:true.
			res.Verified = false
			if beforeOpKind == "remove" || beforeOpKind == "forget_local" {
				res.Disposition = "removed"
				res.Changed = true
				res.Detail = "service removal completed; record no longer present"
			} else {
				res.Disposition = "failed"
				res.Detail = "service record disappeared unexpectedly during recovery"
				errs = append(errs, fmt.Sprintf("%s: %s", s.Name, res.Detail))
			}
		case (svcID != "" && after.Identity != nil && after.Identity.ServiceID != svcID) ||
			(after.Reconcile != nil && opID != "" && after.Reconcile.OperationID != opID):
			// OCL-R17-007: Detect concurrent replacement/supersession explicitly.
			res.Disposition = "superseded"
			res.Changed = true
			res.Verified = false
			res.Detail = "operation was superseded by a newer service identity or operation"
		case after.Reconcile == nil || after.Reconcile.Phase == config.RebindPhaseVerified:
			res.Disposition = "recovered"
			res.Changed = true
			res.Verified = rep.CurrentRuntimeVerified
			res.Detail = "operation settled and verified"
			recovered++
		default:
			res.Changed = after.Reconcile.Phase != beforePhase || after.Revision != s.Revision
			switch after.Reconcile.Phase {
			case config.RebindPhaseAwaitingProof:
				res.Disposition = "awaiting_proof"
				res.Detail = after.Reconcile.LastErrorDetail
			case config.RebindPhaseRecoveryNeeded:
				if after.Reconcile.Disposition == config.RecoveryInspectOnly {
					res.Disposition = "inspect_only"
				} else {
					res.Disposition = "no_op"
				}
				res.Detail = after.Reconcile.LastErrorDetail
			default:
				res.Disposition = "no_op"
				res.Detail = after.Reconcile.LastErrorDetail
			}
		}
		results = append(results, res)
	}
	_ = cc.audit("onboarding_recover", fmt.Sprintf("recovered=%d total=%d errors=%d", recovered, len(results), len(errs)), "ok")
	writeCCJSON(w, http.StatusOK, map[string]any{
		"ok":         len(errs) == 0,
		"recovered":  recovered,
		"results":    results,
		"errors":     errs,
		"onboarding": cc.buildOnboardingStatus(store),
	})
}

func (cc *controlCenterServer) handleOnboardingConnectGuide(w http.ResponseWriter, r *http.Request, store *config.ServiceStore) {
	var req struct {
		ServiceName string `json:"service_name"`
		ClientKind  string `json:"client_kind"` // chatgpt | claude | cursor | generic
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	rec, ok, err := store.Get(strings.TrimSpace(req.ServiceName))
	if err != nil {
		writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if !ok {
		writeCCJSON(w, http.StatusNotFound, map[string]string{"error": "unknown service"})
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.ClientKind))
	if kind == "" {
		kind = "generic"
	}
	pubURL := strings.TrimSpace(rec.PublicURL)
	if pubURL == "" {
		pubURL = fmt.Sprintf("https://<your-relay>/r/<route-id>/mcp (start service %q to bind URL)", rec.Name)
	}
	steps := []string{
		fmt.Sprintf("1. Use MCP Server URL: %s", pubURL),
		"2. Complete OAuth authorization when prompted (PKCE S256 + RFC 8707 resource binding).",
		fmt.Sprintf("3. Approve the transaction-bound consent request in Control Center or via `ocliv service approve %s`.", rec.Name),
	}
	switch kind {
	case "chatgpt":
		steps = append([]string{"0. In ChatGPT Settings -> Connectors -> Create Custom Connector (OAuth / MCP)."}, steps...)
	case "claude":
		steps = append([]string{"0. In Claude Settings -> Integrations -> Add Custom MCP Connector."}, steps...)
	case "cursor":
		steps = append([]string{"0. In Cursor Settings -> MCP -> Add Remote HTTP/SSE MCP Server."}, steps...)
	}
	writeCCJSON(w, http.StatusOK, map[string]any{
		"service_name":    rec.Name,
		"client_kind":     kind,
		"public_url":      pubURL,
		"required_scopes": []string{"mcp:tools", "offline_access"},
		"steps":           steps,
	})
}
