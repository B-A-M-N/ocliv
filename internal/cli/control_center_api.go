package cli

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/config"
)

func (cc *controlCenterServer) handleAPI(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	id := cc.identitySnapshot()
	store, err := openServices()
	if err != nil {
		writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	switch {
	case path == "/api/auth/logout" && r.Method == http.MethodPost:
		cc.mu.Lock()
		cc.sessionRevoked = true
		cc.mu.Unlock()
		http.SetCookie(w, &http.Cookie{
			Name:     controlCenterSessionCookie,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		_ = cc.audit("session_logout", "operator", "ok")
		writeCCJSON(w, http.StatusOK, map[string]any{"ok": true})
		return

	case path == "/api/setup/update-check" && r.Method == http.MethodGet:
		bi := GetBuildInfo()
		msg := fmt.Sprintf("Installed: v%s (%s, schema V%d). Run `ocliv update --check` to verify signed releases from your relay.", bi.Version, bi.BuildCommit, bi.StoreSchemaVersion)
		writeCCJSON(w, http.StatusOK, map[string]any{"ok": true, "installed": bi, "message": msg})
		return

	case path == "/api/onboarding/status" && r.Method == http.MethodGet:
		writeCCJSON(w, http.StatusOK, cc.buildOnboardingStatus(store))
		return

	case path == "/api/onboarding/enroll" && r.Method == http.MethodPost:
		cc.handleOnboardingEnroll(w, r, store)
		return

	case path == "/api/onboarding/recover" && r.Method == http.MethodPost:
		cc.handleOnboardingRecover(w, r, store)
		return

	case path == "/api/onboarding/connect-guide" && r.Method == http.MethodPost:
		cc.handleOnboardingConnectGuide(w, r, store)
		return

	case path == "/api/status" && r.Method == http.MethodGet:
		relayReachable := false
		if id.Key != nil {
			if _, _, perr := fetchRelayPublications(id.RelayURL, id.Key, id.KeyID, cc.ops); perr == nil {
				relayReachable = true
			}
		}
		writeCCJSON(w, http.StatusOK, map[string]any{
			"relay_url":       id.RelayURL,
			"key_id":          id.KeyID,
			"enrolled":        id.Key != nil,
			"relay_reachable": relayReachable,
			"version":         buildVersionInfo(),
		})
		return

	case path == "/api/services" && r.Method == http.MethodGet:
		_ = reconcilePendingRemovalTombstones(config.ActiveProfile(), store)
		svcs, err := store.List()
		if err != nil {
			writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		out := make([]map[string]any, 0, len(svcs))
		for _, rec := range svcs {
			rk, rKeyID := id.Key, id.KeyID
			if rec.Profile != "" && rec.Profile != config.ActiveProfile() {
				if pk, pkID, kerr := loadKeyForProfile(rec.Profile); kerr == nil {
					rk, rKeyID = pk, pkID
				}
			}
			rep := inspectServiceStatus(rec, rk, rKeyID, cc.ops)
			out = append(out, safeStatusReport(rep))
		}
		writeCCJSON(w, http.StatusOK, map[string]any{"services": out})
		return

	case path == "/api/services" && r.Method == http.MethodPost:
		var body struct {
			Name           string `json:"name"`
			Port           int    `json:"port"`
			Path           string `json:"path"`
			Type           string `json:"type"`
			Authentication string `json:"authentication"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if err := validateMCPServiceName(body.Name); err != nil {
			writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if body.Port < 1 || body.Port > 65535 {
			writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "port must be 1..65535"})
			return
		}
		if cc.port > 0 && body.Port == cc.port {
			writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "refusing to publish the local Ocliv Control Center port"})
			return
		}
		if body.Type == "" {
			body.Type = "mcp"
		}
		if body.Path == "" {
			body.Path = "/mcp"
		}
		if body.Authentication == "" {
			body.Authentication = "ocliv-managed"
		}
		_, _, _, regErr := registerHostedService(serviceAddRequest{
			Name:        body.Name,
			Type:        body.Type,
			LocalURL:    fmt.Sprintf("http://127.0.0.1:%d%s", body.Port, body.Path),
			Auth:        body.Authentication,
			Profile:     config.ActiveProfile(),
			BackendMode: config.BackendAttached,
		}, cc.ops)
		if regErr != nil {
			cc.audit("service_add", body.Name, "error")
			writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": regErr.Error()})
			return
		}
		out, _, startErr := startHostedService(serviceStartRequest{Name: body.Name}, cc.ops)
		confirmed := startErr == nil && out.Status.State == ServiceStateServing && out.Status.Health == HealthReady && out.ConfigurationApplied && out.CurrentRuntimeVerified
		cc.audit("service_add", body.Name, fmt.Sprintf("confirmed=%v config_applied=%v runtime_verified=%v", confirmed, out.ConfigurationApplied, out.CurrentRuntimeVerified))
		writeCCJSON(w, http.StatusOK, map[string]any{
			"confirmed":                confirmed,
			"status":                   out.Status.State,
			"operation_id":             out.OperationID,
			"configuration_applied":    out.ConfigurationApplied,
			"current_runtime_verified": out.CurrentRuntimeVerified,
			"pending_verification":     out.PendingVerification,
			"desired_generation":       out.Record.ConfigGeneration,
			"observed_generation":      out.Status.ObservedConfigGeneration,
			"applied_generation":       out.Record.AppliedConfigGeneration,
			"public_url":               out.Status.PublicURL,
			"publication_id":           out.Status.PublicationID,
			"detail":                   sanitizeMCPError(startErr),
		})
		return

	case path == "/api/agents/permissions" && r.Method == http.MethodGet:
		pol, err := loadAgentPermissionsPolicy()
		if err != nil {
			writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeCCJSON(w, http.StatusOK, pol)
		return

	case path == "/api/agents/permissions" && r.Method == http.MethodPut:
		var env struct {
			ExpectedRevision *int64                  `json:"expected_revision"`
			Policy           *AgentPermissionsPolicy `json:"policy"`
		}
		var rawDoc json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&rawDoc); err != nil {
			writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid permissions payload"})
			return
		}
		if err := json.Unmarshal(rawDoc, &env); err != nil || env.Policy == nil {
			writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "permissions payload must wrap {expected_revision, policy}"})
			return
		}
		if env.ExpectedRevision == nil || *env.ExpectedRevision < 0 {
			writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "expected_revision is required for policy updates"})
			return
		}
		if aerr := cc.audit("permissions_save", "agent-permissions.json", fmt.Sprintf("expected_rev=%d", *env.ExpectedRevision)); aerr != nil {
			writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log write failed: " + aerr.Error()})
			return
		}
		saved, serr := saveAgentPermissionsPolicyCAS(*env.Policy, *env.ExpectedRevision)
		if errors.Is(serr, ErrPolicyConflict) {
			writeCCJSON(w, http.StatusConflict, map[string]string{"error": serr.Error()})
			return
		}
		if serr != nil {
			writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": serr.Error()})
			return
		}
		writeCCJSON(w, http.StatusOK, map[string]any{"ok": true, "policy": saved})
		return

	case path == "/api/agents/requests" && r.Method == http.MethodGet:
		reqs, err := listOperatorApprovalRequests()
		if err != nil {
			writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeCCJSON(w, http.StatusOK, map[string]any{"requests": reqs})
		return

	case strings.HasPrefix(path, "/api/agents/requests/") && strings.HasSuffix(path, "/decide") && r.Method == http.MethodPost:
		reqID := strings.TrimSuffix(strings.TrimPrefix(path, "/api/agents/requests/"), "/decide")
		var body struct {
			Decision string `json:"decision"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if aerr := cc.audit("approval_request_"+body.Decision, reqID, "attempt"); aerr != nil {
			writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log write failed: " + aerr.Error()})
			return
		}
		updated, err := decideOperatorApprovalRequest(reqID, body.Decision)
		if err != nil {
			writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeCCJSON(w, http.StatusOK, map[string]any{"ok": true, "request": updated})
		return

	case path == "/api/setup/install-shortcut" && r.Method == http.MethodPost:
		dest, err := installDesktopShortcut()
		if err != nil {
			writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		cc.audit("install_shortcut", dest, "ok")
		writeCCJSON(w, http.StatusOK, map[string]any{"ok": true, "path": dest})
		return
	}

	// Per-service operator routes: /api/services/{name}/{action}
	if strings.HasPrefix(path, "/api/services/") {
		rest := strings.TrimPrefix(path, "/api/services/")
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		svcName, action := parts[0], parts[1]
		if err := validateMCPServiceName(svcName); err != nil {
			writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		rec, ok, err := store.Get(svcName)
		if err != nil || !ok {
			writeCCJSON(w, http.StatusNotFound, map[string]string{"error": "unknown service"})
			return
		}
		rURL := rec.RelayURL
		if rURL == "" {
			rURL = id.RelayURL
		}
		switch {
		case action == "enable" && r.Method == http.MethodPost:
			out, _, serr := startHostedService(serviceStartRequest{Name: rec.Name}, cc.ops)
			confirmed := serr == nil && out.Status.State == ServiceStateServing && out.Status.Health == HealthReady && out.ConfigurationApplied && out.CurrentRuntimeVerified
			cc.audit("service_enable", rec.Name, fmt.Sprintf("confirmed=%v config_applied=%v runtime_verified=%v", confirmed, out.ConfigurationApplied, out.CurrentRuntimeVerified))
			writeCCJSON(w, http.StatusOK, map[string]any{
				"confirmed":                confirmed,
				"status":                   out.Status.State,
				"operation_id":             out.OperationID,
				"configuration_applied":    out.ConfigurationApplied,
				"current_runtime_verified": out.CurrentRuntimeVerified,
				"pending_verification":     out.PendingVerification,
				"desired_generation":       out.Record.ConfigGeneration,
				"observed_generation":      out.Status.ObservedConfigGeneration,
				"applied_generation":       out.Record.AppliedConfigGeneration,
				"public_url":               out.Status.PublicURL,
				"detail":                   sanitizeMCPError(serr),
			})
			return

		case action == "disable" && r.Method == http.MethodPost:
			res := stopServiceAuthoritatively(store, rec, id.Key, id.KeyID, cc.ops)
			confirmed := res.Stopped && res.RemoteDisabled
			cc.audit("service_disable", rec.Name, fmt.Sprintf("confirmed=%v", confirmed))
			writeCCJSON(w, http.StatusOK, map[string]any{
				"confirmed":             confirmed,
				"status":                res.State,
				"public_access_blocked": res.RemoteDisabled,
				"url_retained":          res.RetainedURL != "",
				"detail":                res.Detail,
			})
			return

		case action == "reconcile" && r.Method == http.MethodPost:
			rep, rerr := reconcileServiceOnce(store, rec.Name, id.Key, id.KeyID, cc.ops, time.Now())
			updatedRec, _, _ := store.Get(rec.Name)
			wantGen := updatedRec.ConfigGeneration
			if wantGen <= 0 {
				wantGen = 1
			}
			configApplied := updatedRec.AppliedConfigGeneration >= wantGen
			currentVerified := rep.CurrentRuntimeVerified && rep.ObservedConfigGeneration == wantGen
			pendingVerification := rep.State == ServiceStateServing && (!configApplied || !currentVerified)
			confirmed := rerr == nil && rep.Health == HealthReady && configApplied && currentVerified
			opPhase := ""
			opID := ""
			disp := ""
			if updatedRec.Reconcile != nil {
				opPhase = string(updatedRec.Reconcile.Phase)
				opID = updatedRec.Reconcile.OperationID
				disp = string(updatedRec.Reconcile.Disposition)
			}
			cc.audit("service_reconcile", rec.Name, fmt.Sprintf("confirmed=%v config_applied=%v runtime_verified=%v", confirmed, configApplied, currentVerified))
			writeCCJSON(w, http.StatusOK, map[string]any{
				"confirmed":                confirmed,
				"status":                   rep.State,
				"operation_id":             opID,
				"operation_phase":          opPhase,
				"recovery_disposition":     disp,
				"configuration_applied":    configApplied,
				"current_runtime_verified": currentVerified,
				"pending_verification":     pendingVerification,
				"desired_generation":       updatedRec.ConfigGeneration,
				"observed_generation":      rep.ObservedConfigGeneration,
				"applied_generation":       updatedRec.AppliedConfigGeneration,
				"detail":                   sanitizeMCPError(rerr),
			})
			return

		case action == "remove" && r.Method == http.MethodPost:
			pubID, remErr := removeServiceAuthoritatively(store, rec, id.Key, id.KeyID, cc.ops)
			confirmed := remErr == nil
			cc.audit("service_remove", rec.Name, fmt.Sprintf("confirmed=%v", confirmed))
			writeCCJSON(w, http.StatusOK, map[string]any{"confirmed": confirmed, "publication_id": pubID, "detail": sanitizeMCPError(remErr)})
			return

		case action == "pending" && r.Method == http.MethodGet:
			pubID, _, found, rerr := resolveRelayPublication(rURL, id.Key, id.KeyID, rec, cc.ops)
			if rerr != nil {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to resolve publication: " + sanitizeMCPError(rerr)})
				return
			}
			if !found {
				writeCCJSON(w, http.StatusOK, map[string]any{"pending": []any{}, "pending_transactions": []any{}})
				return
			}
			st, body, cerr := cc.ops.mgmtCall(rURL, id.Key, id.KeyID, http.MethodGet, "/v1/agent/mcp-routes/"+pubID+"/authz/pending")
			if cerr != nil || st != http.StatusOK {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to query pending approvals"})
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write(body)
			return

		case action == "clients" && r.Method == http.MethodGet:
			pubID, _, found, rerr := resolveRelayPublication(rURL, id.Key, id.KeyID, rec, cc.ops)
			if rerr != nil || !found {
				writeCCJSON(w, http.StatusOK, map[string]any{"clients": []any{}, "detail": "No active publication found."})
				return
			}
			st, body, cerr := cc.ops.mgmtCall(rURL, id.Key, id.KeyID, http.MethodGet, "/v1/agent/mcp-routes/"+pubID+"/authz/clients")
			if cerr != nil || st != http.StatusOK {
				writeCCJSON(w, http.StatusOK, map[string]any{"clients": []any{}, "detail": fmt.Sprintf("Authoritative client inventory unavailable (relay HTTP %d).", st)})
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write(body)
			return

		case action == "decide-tx" && r.Method == http.MethodPost:
			var body struct {
				Challenge string `json:"challenge"`
				Decision  string `json:"decision"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
				return
			}
			if err := validateMCPSafeID(body.Challenge, "challenge"); err != nil || (body.Decision != "approve" && body.Decision != "deny") {
				writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid challenge or decision"})
				return
			}
			pubID, _, found, rerr := resolveRelayPublication(rURL, id.Key, id.KeyID, rec, cc.ops)
			if rerr != nil || !found {
				writeCCJSON(w, http.StatusNotFound, map[string]string{"error": "no publication found"})
				return
			}
			if aerr := cc.audit("visitor_tx_"+body.Decision, rec.Name+"/"+pubID, "attempt"); aerr != nil {
				writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log write failed: " + aerr.Error()})
				return
			}
			st, respBody, cerr := cc.ops.mgmtCall(rURL, id.Key, id.KeyID, http.MethodPost, "/v1/agent/mcp-routes/"+pubID+"/authz/consents/"+body.Challenge+"/"+body.Decision)
			if cerr != nil || (st != http.StatusOK && st != http.StatusCreated) {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("relay returned HTTP %d", st)})
				return
			}
			var decRes struct {
				Challenge string `json:"challenge"`
				ClientID  string `json:"client_id"`
				Decision  string `json:"decision"`
				RouteID   string `json:"route_id"`
			}
			wantDec := "approved"
			if body.Decision == "deny" {
				wantDec = "denied"
			}
			if uerr := json.Unmarshal(respBody, &decRes); uerr != nil ||
				decRes.Challenge != body.Challenge || decRes.Decision != wantDec ||
				decRes.ClientID == "" || (decRes.RouteID != "" && decRes.RouteID != pubID) {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": "relay returned invalid or mismatched consent decision response"})
				return
			}
			stage := "AWAITING_BROWSER_COMPLETION"
			if wantDec == "denied" {
				stage = "OPERATOR_DENIED"
			}
			var enriched map[string]any
			if json.Unmarshal(respBody, &enriched) == nil {
				enriched["stage"] = stage
				enriched["operator_decision_committed"] = true
				writeCCJSON(w, http.StatusOK, enriched)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write(respBody)
			return

		case action == "revoke-client" && r.Method == http.MethodPost:
			var body struct {
				ClientID string `json:"client_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || validateMCPSafeID(body.ClientID, "client_id") != nil {
				writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid client_id"})
				return
			}
			pubID, _, found, rerr := resolveRelayPublication(rURL, id.Key, id.KeyID, rec, cc.ops)
			if rerr != nil || !found {
				writeCCJSON(w, http.StatusNotFound, map[string]string{"error": "no publication found"})
				return
			}
			if aerr := cc.audit("revoke_client", rec.Name+"/"+body.ClientID, "attempt"); aerr != nil {
				writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log write failed: " + aerr.Error()})
				return
			}
			st, _, cerr := cc.ops.mgmtCall(rURL, id.Key, id.KeyID, http.MethodPost, "/v1/agent/mcp-routes/"+pubID+"/authz/revoke/"+body.ClientID)
			if cerr != nil || st != http.StatusOK {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("revoke failed (HTTP %d)", st)})
				return
			}
			writeCCJSON(w, http.StatusOK, map[string]any{"ok": true, "confirmed": true})
			return

		case action == "trust" && r.Method == http.MethodPost:
			var body struct {
				Preset      string `json:"preset"`
				RedirectURI string `json:"redirect_uri"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
				return
			}
			pubID, _, found, rerr := resolveRelayPublication(rURL, id.Key, id.KeyID, rec, cc.ops)
			if rerr != nil || !found {
				writeCCJSON(w, http.StatusNotFound, map[string]string{"error": "no publication found"})
				return
			}
			if aerr := cc.audit("trust_policy_add", rec.Name, "attempt"); aerr != nil {
				writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log write failed: " + aerr.Error()})
				return
			}
			var redirects []string
			if body.RedirectURI != "" {
				redirects = []string{body.RedirectURI}
			}
			polRes, status, _, perr := applyTrustPolicyToRoute(rURL, id.Key, id.KeyID, pubID, body.Preset, redirects, cc.ops)
			if perr != nil {
				writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": perr.Error()})
				return
			}
			writeCCJSON(w, http.StatusOK, map[string]any{"ok": true, "status": status, "policy": polRes})
			return

		case action == "connections" && r.Method == http.MethodGet:
			pubID, _, found, rerr := resolveRelayPublication(rURL, id.Key, id.KeyID, rec, cc.ops)
			if rerr != nil || !found {
				writeCCJSON(w, http.StatusNotFound, map[string]string{"error": "no publication found"})
				return
			}
			st, raw, cerr := cc.ops.mgmtCall(rURL, id.Key, id.KeyID, http.MethodGet, "/v1/agent/mcp-routes/"+pubID+"/authz/enrollments")
			if cerr != nil || st != http.StatusOK {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("list connections failed (HTTP %d)", st)})
				return
			}
			var listResp struct {
				Enrollments         []authz.Enrollment `json:"enrollments"`
				AuthorizationStates map[string]string  `json:"authorization_states"`
			}
			if err := json.Unmarshal(raw, &listResp); err != nil {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid connections response"})
				return
			}
			var obs []authz.HostObservation
			if ost, obody, oerr := cc.ops.mgmtCall(rURL, id.Key, id.KeyID, http.MethodGet, "/v1/agent/mcp-routes/"+pubID+"/observations"); oerr == nil && ost == http.StatusOK {
				var obsResp struct {
					Observations []authz.HostObservation `json:"observations"`
				}
				_ = json.Unmarshal(obody, &obsResp)
				obs = obsResp.Observations
			}
			now := time.Now().UTC()
			views := make([]PrivateConnectionView, 0, len(listResp.Enrollments))
			for _, e := range listResp.Enrollments {
				v := buildPrivateConnectionView(e, listResp.AuthorizationStates[e.ID], obs, now)
				views = append(views, v)
			}
			writeCCJSON(w, http.StatusOK, map[string]any{"connections": views})
			return

		case action == "connections" && r.Method == http.MethodPost:
			var body *struct {
				Label         string   `json:"label"`
				TTLSeconds    int      `json:"ttl_seconds"`
				AllowedScopes []string `json:"allowed_scopes"`
			}
			dec := json.NewDecoder(r.Body)
			if err := dec.Decode(&body); err != nil || body == nil {
				writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
				return
			}
			var extra json.RawMessage
			if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
				writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
				return
			}
			pubID, _, found, rerr := resolveRelayPublication(rURL, id.Key, id.KeyID, rec, cc.ops)
			if rerr != nil || !found {
				writeCCJSON(w, http.StatusNotFound, map[string]string{"error": "no publication found"})
				return
			}
			if aerr := cc.audit("create_connection", rec.Name, "attempt"); aerr != nil {
				writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log write failed: " + aerr.Error()})
				return
			}
			// Shared typed operation (OCL-CLOSE-001, OCL-CLOSE-004): the
			// Control Center never invents its own TTL/label/scope policy.
			resp, status, cerr := CreatePrivateConnection(PublicationManagementTarget{
				RelayURL: rURL,
				RouteID:  pubID,
				KeyID:    id.KeyID,
				Key:      id.Key,
			}, authz.EnrollMintRequest{
				Label:         body.Label,
				TTLSeconds:    body.TTLSeconds,
				AllowedScopes: body.AllowedScopes,
			}, cc.ops)
			if cerr != nil || resp == nil {
				writeCCJSON(w, enrollmentRelayErrorStatus(status, cerr), map[string]string{"error": fmt.Sprintf("create connection failed (HTTP %d): %v", status, cerr)})
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			writeCCJSON(w, http.StatusCreated, resp)
			return

		case action == "connections/reauthorize" && r.Method == http.MethodPost:
			var body struct {
				ConnectionID string `json:"connection_id"`
				TTLSeconds   int    `json:"ttl_seconds"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || validateMCPSafeID(body.ConnectionID, "connection_id") != nil {
				writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid connection_id"})
				return
			}
			pubID, _, found, rerr := resolveRelayPublication(rURL, id.Key, id.KeyID, rec, cc.ops)
			if rerr != nil || !found {
				writeCCJSON(w, http.StatusNotFound, map[string]string{"error": "no publication found"})
				return
			}
			if aerr := cc.audit("reauthorize_connection", rec.Name+"/"+body.ConnectionID, "attempt"); aerr != nil {
				writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log write failed: " + aerr.Error()})
				return
			}
			reqBytes, _ := json.Marshal(map[string]any{"ttl_seconds": body.TTLSeconds})
			st, respRaw, cerr := cc.ops.callMgmtBody(rURL, id.Key, id.KeyID, http.MethodPost, "/v1/agent/mcp-routes/"+pubID+"/authz/enrollments/"+body.ConnectionID+"/reauthorize", reqBytes)
			if cerr != nil || st != http.StatusCreated {
				writeCCJSON(w, enrollmentRelayErrorStatus(st, cerr), map[string]string{"error": fmt.Sprintf("reauthorize connection failed (HTTP %d)", st)})
				return
			}
			var created map[string]any
			if err := json.Unmarshal(respRaw, &created); err != nil {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid reauthorize response"})
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			writeCCJSON(w, http.StatusCreated, created)
			return

		case action == "connections/revoke" && r.Method == http.MethodPost:
			var body struct {
				ConnectionID string `json:"connection_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || validateMCPSafeID(body.ConnectionID, "connection_id") != nil {
				writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid connection_id"})
				return
			}
			pubID, _, found, rerr := resolveRelayPublication(rURL, id.Key, id.KeyID, rec, cc.ops)
			if rerr != nil || !found {
				writeCCJSON(w, http.StatusNotFound, map[string]string{"error": "no publication found"})
				return
			}
			if aerr := cc.audit("revoke_connection", rec.Name+"/"+body.ConnectionID, "attempt"); aerr != nil {
				writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log write failed: " + aerr.Error()})
				return
			}
			st, _, cerr := cc.ops.mgmtCall(rURL, id.Key, id.KeyID, http.MethodDelete, "/v1/agent/mcp-routes/"+pubID+"/authz/enrollments/"+body.ConnectionID)
			if cerr != nil || st != http.StatusOK {
				writeCCJSON(w, enrollmentRelayErrorStatus(st, cerr), map[string]string{"error": fmt.Sprintf("revoke connection failed (HTTP %d)", st)})
				return
			}
			writeCCJSON(w, http.StatusOK, map[string]any{"ok": true, "confirmed": true})
			return

		case action == "agent-credentials" && r.Method == http.MethodGet:
			pubID, _, found, rerr := resolveRelayPublication(rURL, id.Key, id.KeyID, rec, cc.ops)
			if rerr != nil || !found {
				writeCCJSON(w, http.StatusNotFound, map[string]string{"error": "no publication found"})
				return
			}
			st, raw, cerr := cc.ops.mgmtCall(rURL, id.Key, id.KeyID, http.MethodGet, "/v1/agent/mcp-routes/"+pubID+"/authz/agent-credentials")
			if cerr != nil || st != http.StatusOK {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("list agent credentials failed (HTTP %d)", st)})
				return
			}
			var listResp struct {
				AgentCredentials []authz.AgentCredential `json:"agent_credentials"`
				EffectiveStatus  map[string]string       `json:"effective_status"`
			}
			if err := json.Unmarshal(raw, &listResp); err != nil {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid agent credentials response"})
				return
			}
			// effective_status is the relay's authoritative durable status
			// (OCL-R28-017); pass it through unchanged when present.
			writeCCJSON(w, http.StatusOK, map[string]any{"agent_credentials": listResp.AgentCredentials, "effective_status": listResp.EffectiveStatus})
			return

		case action == "agent-credentials" && r.Method == http.MethodPost:
			// Issue: one-time secret display. The raw key passes through this
			// response exactly once and is never persisted server-side or in
			// browser storage (OCL-AGENT-008).
			var body struct {
				Label      string `json:"label"`
				TTLSeconds int    `json:"ttl_seconds"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			pubID, _, found, rerr := resolveRelayPublication(rURL, id.Key, id.KeyID, rec, cc.ops)
			if rerr != nil || !found {
				writeCCJSON(w, http.StatusNotFound, map[string]string{"error": "no publication found"})
				return
			}
			if aerr := cc.audit("create_agent_credential", rec.Name, "attempt"); aerr != nil {
				writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log write failed: " + aerr.Error()})
				return
			}
			reqBytes, _ := json.Marshal(map[string]any{"label": body.Label, "ttl_seconds": body.TTLSeconds})
			st, respRaw, cerr := cc.ops.callMgmtBody(rURL, id.Key, id.KeyID, http.MethodPost, "/v1/agent/mcp-routes/"+pubID+"/authz/agent-credentials", reqBytes)
			if cerr != nil || st != http.StatusCreated {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("create agent credential failed (HTTP %d): %s", st, strings.TrimSpace(string(respRaw)))})
				return
			}
			var created map[string]any
			if err := json.Unmarshal(respRaw, &created); err != nil {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid create agent credential response"})
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			writeCCJSON(w, http.StatusCreated, created)
			return

		case action == "agent-credentials/revoke" && r.Method == http.MethodPost:
			var body struct {
				CredentialID string `json:"credential_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || validateMCPSafeID(body.CredentialID, "credential_id") != nil {
				writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid credential_id"})
				return
			}
			pubID, _, found, rerr := resolveRelayPublication(rURL, id.Key, id.KeyID, rec, cc.ops)
			if rerr != nil || !found {
				writeCCJSON(w, http.StatusNotFound, map[string]string{"error": "no publication found"})
				return
			}
			if aerr := cc.audit("revoke_agent_credential", rec.Name+"/"+body.CredentialID, "attempt"); aerr != nil {
				writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log write failed: " + aerr.Error()})
				return
			}
			st, _, cerr := cc.ops.mgmtCall(rURL, id.Key, id.KeyID, http.MethodDelete, "/v1/agent/mcp-routes/"+pubID+"/authz/agent-credentials/"+body.CredentialID)
			if cerr != nil || st != http.StatusOK {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("revoke agent credential failed (HTTP %d)", st)})
				return
			}
			writeCCJSON(w, http.StatusOK, map[string]any{"ok": true, "confirmed": true})
			return

		case action == "agent-credentials/rotate" && r.Method == http.MethodPost:
			var body struct {
				CredentialID string `json:"credential_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || validateMCPSafeID(body.CredentialID, "credential_id") != nil {
				writeCCJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid credential_id"})
				return
			}
			pubID, _, found, rerr := resolveRelayPublication(rURL, id.Key, id.KeyID, rec, cc.ops)
			if rerr != nil || !found {
				writeCCJSON(w, http.StatusNotFound, map[string]string{"error": "no publication found"})
				return
			}
			if aerr := cc.audit("rotate_agent_credential", rec.Name+"/"+body.CredentialID, "attempt"); aerr != nil {
				writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log write failed: " + aerr.Error()})
				return
			}
			st, respRaw, cerr := cc.ops.callMgmtBody(rURL, id.Key, id.KeyID, http.MethodPost, "/v1/agent/mcp-routes/"+pubID+"/authz/agent-credentials/"+body.CredentialID+"/rotate", nil)
			if cerr != nil || st != http.StatusCreated {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("rotate agent credential failed (HTTP %d): %s", st, strings.TrimSpace(string(respRaw)))})
				return
			}
			var rotated map[string]any
			if err := json.Unmarshal(respRaw, &rotated); err != nil {
				writeCCJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid rotate response"})
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			writeCCJSON(w, http.StatusCreated, rotated)
			return

		case action == "connect-google" && r.Method == http.MethodGet:
			var binding *config.ProviderBinding
			if rec.ProviderBindings != nil {
				if b, ok := rec.ProviderBindings["google"]; ok {
					binding = &b
				}
			}
			writeCCJSON(w, http.StatusOK, map[string]any{"ok": true, "binding": binding})
			return

		case action == "connect-google" && r.Method == http.MethodPost:
			// Operator-only confidential client provisioning reusing canonical cli_connect.go.
			// Never exposed through agent-visible MCP tools.
			var body struct {
				Type         string   `json:"type"`
				RedirectURI  string   `json:"redirect_uri"`
				RedirectURIs []string `json:"redirect_uris"`
				Update       bool     `json:"update"`
				Reconnect    bool     `json:"reconnect"`
				Approve      *bool    `json:"approve"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			redirects := append([]string(nil), body.RedirectURIs...)
			if strings.TrimSpace(body.RedirectURI) != "" {
				redirects = append(redirects, strings.TrimSpace(body.RedirectURI))
			}
			connType := strings.ToLower(strings.TrimSpace(body.Type))
			if connType == "" {
				connType = "gemini"
			}
			if len(redirects) == 0 && connType == "gemini" {
				redirects = []string{"https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp"}
			}
			approve := true
			if body.Approve != nil {
				approve = *body.Approve
			}
			if aerr := cc.audit("connect_google", rec.Name, fmt.Sprintf("type=%s update=%v reconnect=%v", connType, body.Update, body.Reconnect)); aerr != nil {
				writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log write failed: " + aerr.Error()})
				return
			}
			res, httpCode, perr := provisionGoogleConnectionCanonical(googleConnectRequest{
				ServiceName:    rec.Name,
				Profile:        rec.Profile,
				ConnectionType: connType,
				RedirectURIs:   redirects,
				Approve:        approve,
				Update:         body.Update,
				Reconnect:      body.Reconnect,
			}, cc.ops, &http.Client{Timeout: 8 * time.Second})
			if perr != nil {
				writeCCJSON(w, httpCode, map[string]string{"error": perr.Error()})
				return
			}
			writeCCJSON(w, http.StatusOK, map[string]any{
				"ok":                     true,
				"idempotent":             res.Idempotent,
				"url":                    res.URL,
				"client_id":              res.ClientID,
				"client_secret":          res.ClientSecret,
				"authorization_endpoint": res.AuthorizationEndpoint,
				"token_endpoint":         res.TokenEndpoint,
				"refresh_policy":         res.RefreshPolicy,
				"status":                 res.Status,
				"stage":                  res.Stage,
				"binding":                res.Binding,
				"detail":                 res.Detail,
			})
			return

		case action == "connect-google" && r.Method == http.MethodDelete:
			if aerr := cc.audit("revoke_google", rec.Name, "attempt"); aerr != nil {
				writeCCJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log write failed: " + aerr.Error()})
				return
			}
			binding, httpCode, rerr := revokeGoogleConnectionCanonical(rec.Name, rec.Profile, cc.ops)
			if rerr != nil {
				writeCCJSON(w, httpCode, map[string]string{"error": rerr.Error()})
				return
			}
			writeCCJSON(w, http.StatusOK, map[string]any{"ok": true, "binding": binding})
			return

		case action == "verify" && r.Method == http.MethodPost:
			v := runAuthenticatedServiceVerification(rec, rURL, id.Key, id.KeyID, cc.ops, &http.Client{Timeout: 8 * time.Second}, false)
			writeCCJSON(w, http.StatusOK, map[string]any{
				"ok":                  v.OK,
				"checked_at":          time.Now().UTC().Format(time.RFC3339),
				"verification_source": v.VerificationSource,
				"qualification_level": v.QualificationLevel,
				"detail":              v.Detail,
				"stages":              v.Stages,
			})
			return
		}
	}
	http.NotFound(w, r)
}

// enrollmentRelayErrorStatus preserves actionable relay failures while
// treating transport errors and malformed success responses as gateway errors.
func enrollmentRelayErrorStatus(status int, _ error) int {
	if status == 0 {
		return http.StatusBadGateway
	}
	switch status {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusTooManyRequests:
		return status
	default:
		return http.StatusBadGateway
	}
}
