package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/B-A-M-N/ocliv/internal/config"
)

// TestAuditR14_015_ControlCenterGuidedOnboardingWorkflow verifies OCL-R14-015:
// /api/onboarding/status reflects the 6-stage journey (Install -> Configure ->
// Enroll -> Publish -> Connect -> Maintain) and /api/onboarding/connect-guide
// produces client-specific connection instructions for published services.
func TestAuditR14_015_ControlCenterGuidedOnboardingWorkflow(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)
	store, err := openServices()
	if err != nil {
		t.Fatal(err)
	}
	cc, err := newControlCenterServer("127.0.0.1:0", "https://relay.example.test", nil, "", serviceOps{})
	if err != nil {
		t.Fatal(err)
	}

	// Stage 1: Fresh host without setup/enrollment/services.
	st1 := cc.buildOnboardingStatus(store)
	if len(st1.Stages) != 6 {
		t.Fatalf("expected 6 onboarding stages, got %d", len(st1.Stages))
	}
	if st1.Stages[0].ID != "install" || st1.Stages[0].Status != "complete" {
		t.Fatalf("expected install complete, got %+v", st1.Stages[0])
	}
	if st1.CurrentStage != "configure" {
		t.Fatalf("expected current_stage=configure on fresh host, got %q", st1.CurrentStage)
	}

	// Add a disabled/unverified service with a PublicURL: OCL-R15-016 requires
	// that neither Publish nor Connect is marked complete!
	if err := store.Put(config.ServiceRecord{
		Name:         "notes-mcp",
		Type:         "mcp",
		DesiredState: config.DesiredDisabled,
		BackendMode:  config.BackendAttached,
		LocalURL:     "http://127.0.0.1:3000",
		PublicURL:    "https://relay.example.test/r/r-notes/mcp",
	}); err != nil {
		t.Fatal(err)
	}
	stDisabled := cc.buildOnboardingStatus(store)
	if stDisabled.Stages[3].Status == "complete" {
		t.Fatalf("OCL-R15-016 violated: disabled service marked Publish complete: %+v", stDisabled.Stages[3])
	}
	if stDisabled.Stages[4].Status == "complete" {
		t.Fatalf("OCL-R15-016 violated: PublicURL alone marked Connect complete: %+v", stDisabled.Stages[4])
	}

	// OCL-R16-018: Historical persisted RebindPhaseVerified without live runtime
	// inspection MUST NOT mark Publish or Connect complete!
	if err := store.Put(config.ServiceRecord{
		Name:                    "notes-mcp",
		Type:                    "mcp",
		DesiredState:            config.DesiredEnabled,
		BackendMode:             config.BackendAttached,
		LocalURL:                "http://127.0.0.1:3000",
		PublicURL:               "https://relay.example.test/r/r-notes/mcp",
		ConfigGeneration:        1,
		AppliedConfigGeneration: 1,
		Reconcile:               &config.ReconcileStatus{Phase: config.RebindPhaseVerified},
		ProviderBindings: map[string]config.ProviderBinding{
			"chatgpt": {Provider: "chatgpt", Status: "active", Stage: "PROVIDER_LINKED"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	stHistorical := cc.buildOnboardingStatus(store)
	if stHistorical.Stages[3].Status == "complete" || stHistorical.Stages[4].Status == "complete" {
		t.Fatalf("OCL-R16-018 violated: historical persisted state without live runtime proof marked Publish/Connect complete: publish=%s connect=%s",
			stHistorical.Stages[3].Status, stHistorical.Stages[4].Status)
	}

	// Verify /api/onboarding/enroll validates required inputs (OCL-R15-017).
	enrollReq := httptest.NewRequest(http.MethodPost, "/api/onboarding/enroll", bytes.NewReader([]byte(`{"relay_url":""}`)))
	enrollRec := httptest.NewRecorder()
	cc.handleOnboardingEnroll(enrollRec, enrollReq, store)
	if enrollRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty onboarding enroll request, got %d", enrollRec.Code)
	}

	// Verify /api/onboarding/recover succeeds cleanly (OCL-R15-017).
	recReq := httptest.NewRequest(http.MethodPost, "/api/onboarding/recover", bytes.NewReader([]byte(`{}`)))
	recRec := httptest.NewRecorder()
	cc.handleOnboardingRecover(recRec, recReq, store)
	if recRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for onboarding recover, got %d body=%s", recRec.Code, recRec.Body.String())
	}

	body, _ := json.Marshal(map[string]string{
		"service_name": "notes-mcp",
		"client_kind":  "chatgpt",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/onboarding/connect-guide", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	cc.handleOnboardingConnectGuide(rec, req, store)
	if rec.Code != http.StatusOK {
		t.Fatalf("connect-guide status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		ServiceName string   `json:"service_name"`
		ClientKind  string   `json:"client_kind"`
		PublicURL   string   `json:"public_url"`
		Steps       []string `json:"steps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.ServiceName != "notes-mcp" || out.ClientKind != "chatgpt" || out.PublicURL != "https://relay.example.test/r/r-notes/mcp" || len(out.Steps) < 4 {
		t.Fatalf("unexpected connect-guide response: %+v", out)
	}
}
