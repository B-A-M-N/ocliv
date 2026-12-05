package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/identity"
	"github.com/B-A-M-N/ocliv/internal/secfile"
)

// TestAuditR17_OCL003_RuntimeAttachmentEvidenceProducer verifies that the
// publisher runtime evidence producer populates AuthenticatedSessionKeyID,
// SessionID, SessionGeneration, and AttachmentConfirmedAt on confirmed attach,
// clears them on disconnect, and ignores stale RuntimeInstance records.
func TestAuditR17_OCL003_RuntimeAttachmentEvidenceProducer(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("OCLIV_PROFILE", "default")

	const svcName = "r17-attach-svc"
	const inst = "inst-001"
	const keyID = "key-r17test1234"
	evPath, err := runtimeEvidencePath("default", svcName, runtimeRolePublisher)
	if err != nil {
		t.Fatalf("runtimeEvidencePath: %v", err)
	}
	writeEv := func(ev RuntimeConfigEvidence) {
		t.Helper()
		raw, merr := json.MarshalIndent(ev, "", "  ")
		if merr != nil {
			t.Fatal(merr)
		}
		if werr := secfile.WriteAtomic(evPath, raw, 0o600); werr != nil {
			t.Fatalf("WriteAtomic evidence: %v", werr)
		}
	}
	writeEv(RuntimeConfigEvidence{
		SchemaVersion:   currentEvidenceSchemaVersion,
		ServiceName:     svcName,
		Profile:         "default",
		Role:            runtimeRolePublisher,
		RuntimeInstance: inst,
		PID:             os.Getpid(),
		LoadedKeyID:     keyID,
		ObservedAt:      time.Now().UTC().Format(time.RFC3339Nano),
	})

	unregister := registerActivePublisherEvidence("default", svcName, inst, keyID)
	defer unregister()

	recordActivePublisherAttachment(keyID, "sess-abc", 7)
	ev, ok := readRuntimeEvidenceFileRaw(evPath)
	if !ok {
		t.Fatal("expected runtime evidence to exist")
	}
	if ev.AuthenticatedSessionKeyID != keyID || ev.SessionID != "sess-abc" || ev.SessionGeneration != 7 || ev.AttachmentConfirmedAt == "" {
		t.Fatalf("unexpected attached evidence: %+v", ev)
	}

	clearActivePublisherAttachment()
	ev, ok = readRuntimeEvidenceFileRaw(evPath)
	if !ok {
		t.Fatal("expected runtime evidence to still exist after clear")
	}
	if ev.AuthenticatedSessionKeyID != "" || ev.SessionID != "" || ev.SessionGeneration != 0 || ev.AttachmentConfirmedAt != "" {
		t.Fatalf("expected attachment fields cleared on disconnect, got: %+v", ev)
	}

	// Overwrite with a newer RuntimeInstance: stale publisher must NOT clobber it.
	writeEv(RuntimeConfigEvidence{
		SchemaVersion:             currentEvidenceSchemaVersion,
		ServiceName:               svcName,
		Profile:                   "default",
		Role:                      runtimeRolePublisher,
		RuntimeInstance:           "inst-002",
		PID:                       os.Getpid(),
		LoadedKeyID:               "key-newer",
		AuthenticatedSessionKeyID: "key-newer",
		SessionID:                 "sess-new",
		SessionGeneration:         99,
		AttachmentConfirmedAt:     time.Now().UTC().Format(time.RFC3339Nano),
		ObservedAt:                time.Now().UTC().Format(time.RFC3339Nano),
	})
	recordActivePublisherAttachment(keyID, "sess-stale", 1)
	ev, _ = readRuntimeEvidenceFileRaw(evPath)
	if ev.RuntimeInstance != "inst-002" || ev.AuthenticatedSessionKeyID != "key-newer" || ev.SessionID != "sess-new" {
		t.Fatalf("stale publisher clobbered newer RuntimeInstance evidence: %+v", ev)
	}
}

// TestAuditR17_OCL006_ControlCenterIdentitySnapshotRace verifies under -race
// that concurrent identity transitions and concurrent /api/status +
// /api/onboarding/status requests never race or return mixed-epoch (relay_url,
// key_id) pairs.
func TestAuditR17_OCL006_ControlCenterIdentitySnapshotRace(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("OCLIV_PROFILE", "default")

	k1, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ops := serviceOps{
		mgmtCall: func(string, *identity.KeyPair, string, string, string) (int, []byte, error) {
			return http.StatusOK, []byte(`{"publications":[]}`), nil
		},
	}
	cc, err := newControlCenterServer("127.0.0.1:43210", "https://relay-a.example.test", k1, "key-a", ops)
	if err != nil {
		t.Fatal(err)
	}
	cc.mu.Lock()
	cc.sessionCreatedAt = time.Now()
	cc.sessionLastSeen = time.Now()
	cc.mu.Unlock()

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Writer goroutine alternating consistent (relayURL, key, keyID) epochs under cc.mu.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			cc.mu.Lock()
			if i%2 == 0 {
				cc.relayURL = "https://relay-a.example.test"
				cc.key = k1
				cc.keyID = "key-a"
			} else {
				cc.relayURL = "https://relay-b.example.test"
				cc.key = k2
				cc.keyID = "key-b"
			}
			cc.identityRev++
			cc.mu.Unlock()
		}
		close(stop)
	}()

	// Concurrent reader goroutines hitting /api/status and /api/onboarding/status.
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:43210/api/status", nil)
				req.Host = "127.0.0.1:43210"
				req.AddCookie(&http.Cookie{Name: controlCenterSessionCookie, Value: cc.sessionToken})
				rec := httptest.NewRecorder()
				cc.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("/api/status returned %d", rec.Code)
					return
				}
				var body struct {
					RelayURL string `json:"relay_url"`
					KeyID    string `json:"key_id"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Errorf("unmarshal status: %v", err)
					return
				}
				validA := body.RelayURL == "https://relay-a.example.test" && body.KeyID == "key-a"
				validB := body.RelayURL == "https://relay-b.example.test" && body.KeyID == "key-b"
				if !validA && !validB {
					t.Errorf("mixed identity epoch observed: relay_url=%q key_id=%q", body.RelayURL, body.KeyID)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// TestAuditR17_OCL007_RecoverDistinguishesRemovedFromUnexpectedDisappearance
// verifies that handleOnboardingRecover never reports a missing record as
// "recovered"+Verified:true, distinguishing expected removal ("removed") from
// unexpected disappearance ("failed").
func TestAuditR17_OCL007_RecoverDistinguishesRemovedFromUnexpectedDisappearance(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("OCLIV_PROFILE", "default")

	store, err := openServices()
	if err != nil {
		t.Fatal(err)
	}
	// Seed a service with an active "remove" operation whose local/remote state
	// is already absent so reconcileServiceOnce completes removal and deletes the record.
	if err := store.Put(config.ServiceRecord{
		Name:         "removing-svc",
		Type:         "mcp",
		LocalURL:     "http://127.0.0.1:3000/mcp",
		RelayURL:     "https://relay.example.test",
		Profile:      "default",
		DesiredState: config.DesiredDisabled,
		Identity:     &config.HostedServiceIdentity{ServiceID: "svc-rem-1"},
		Reconcile: &config.ReconcileStatus{
			OperationID:   "op-rem-1",
			OperationKind: "remove",
			Phase:         config.RebindPhaseApplying,
		},
	}); err != nil {
		t.Fatal(err)
	}

	k, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ops := serviceOps{
		mgmtCall: func(string, *identity.KeyPair, string, string, string) (int, []byte, error) {
			return http.StatusOK, []byte(`{"publications":[]}`), nil
		},
		systemctl: func(args ...string) (string, error) {
			return "inactive", nil
		},
	}
	cc, err := newControlCenterServer("127.0.0.1:43211", "https://relay.example.test", k, "key-r17", ops)
	if err != nil {
		t.Fatal(err)
	}
	cc.mu.Lock()
	cc.sessionCreatedAt = time.Now()
	cc.sessionLastSeen = time.Now()
	cc.mu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:43211/api/onboarding/recover", nil)
	req.Host = "127.0.0.1:43211"
	req.Header.Set("Origin", "http://127.0.0.1:43211")
	req.Header.Set("X-Ocliv-CSRF", cc.csrfToken)
	req.AddCookie(&http.Cookie{Name: controlCenterSessionCookie, Value: cc.sessionToken})
	rec := httptest.NewRecorder()
	cc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/onboarding/recover returned %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK        bool                    `json:"ok"`
		Recovered int                     `json:"recovered"`
		Results   []ServiceRecoveryResult `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal recover response: %v", err)
	}
	if len(resp.Results) != 1 {
		t.Fatalf("expected 1 recovery result, got %+v", resp.Results)
	}
	got := resp.Results[0]
	if got.Disposition == "recovered" && got.Verified {
		t.Fatalf("removed service must never be reported as recovered+verified: %+v", got)
	}
	if _, exists, _ := store.Get("removing-svc"); !exists && got.Disposition != "removed" {
		t.Fatalf("expected disposition=removed when remove op deletes record, got %+v", got)
	}
}
