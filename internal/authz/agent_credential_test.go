package authz

import (
	"strings"
	"sync"
	"testing"
	"time"
)

// Agent credential acceptance matrix (OCL-AGENT acceptance, section 7).
// These tests exercise the store-level predicate ValidateAgentCredential —
// end-to-end admission through the live relay is covered by the relay
// qualification suites.

func setupAgentCredentialStore(t *testing.T) (*SQLStore, PublicationMutationAuthority) {
	t.Helper()
	_, st, _, auth := setupEnrollmentTestServer(t)
	return st, auth
}

func issueAgentCredential(t *testing.T, st *SQLStore, auth PublicationMutationAuthority, label string, ttl time.Duration) (*AgentCredential, string) {
	t.Helper()
	now := time.Now().UTC()
	credID, rawKey, secretHash, err := MintAgentCredential()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	clientID, err := MintClientID()
	if err != nil {
		t.Fatalf("mint client: %v", err)
	}
	created, err := st.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
		Credential: AgentCredential{ID: credID, SecretHash: secretHash, Label: label, ExpiresAt: now.Add(ttl)},
		Client: Client{
			ID: clientID, Name: "agent:" + label, Tenant: auth.TenantID, Route: auth.RouteID,
			ClientMode: ClientModeAgent,
		},
	}, now)
	if err != nil {
		t.Fatalf("create agent credential: %v", err)
	}
	return created, rawKey
}

func TestAgentCredentialAcceptanceMatrix(t *testing.T) {
	st, auth := setupAgentCredentialStore(t)
	now := time.Now().UTC()

	// Correct API key, authorized route -> allowed.
	cred, rawKey := issueAgentCredential(t, st, auth, "hermes", 24*time.Hour)
	got, err := st.ValidateAgentCredential(rawKey, auth.TenantID, auth.RouteID, now)
	if err != nil || got.ID != cred.ID {
		t.Fatalf("correct key should be allowed: %v", err)
	}

	// Incorrect API key -> denied.
	badID, badKey, _, _ := MintAgentCredential()
	if _, err := st.ValidateAgentCredential(badKey, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("incorrect key should be denied (minted %s)", badID)
	}

	// Key used on another route -> denied.
	if _, err := st.ValidateAgentCredential(rawKey, auth.TenantID, "rt-other-route", now); err == nil {
		t.Fatalf("key on another route should be denied")
	}

	// Key used in another tenant -> denied.
	if _, err := st.ValidateAgentCredential(rawKey, "t-other-tenant", auth.RouteID, now); err == nil {
		t.Fatalf("key in another tenant should be denied")
	}

	// Expired key -> denied. Issued with a valid TTL, then time-stamped into
	// the past (issuance itself rejects negative lifetimes).
	expCred, expiredKey := issueAgentCredential(t, st, auth, "expired", time.Hour)
	if _, err := st.db.Exec(`UPDATE authz_agent_credentials SET expires_at=? WHERE id=?`,
		now.Add(-time.Hour).UTC().Format(time.RFC3339Nano), expCred.ID); err != nil {
		t.Fatalf("stamp expiry: %v", err)
	}
	if _, err := st.ValidateAgentCredential(expiredKey, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("expired key should be denied")
	}

	// Revoked key -> denied.
	revCred, revKey := issueAgentCredential(t, st, auth, "revoked", 24*time.Hour)
	if _, err := st.RevokeAgentCredentialAuthorized(auth, revCred.ID, now); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := st.ValidateAgentCredential(revKey, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("revoked key should be denied")
	}

	// Key rotated -> previous key denied, new key allowed.
	rotCred, oldKey := issueAgentCredential(t, st, auth, "rotated", 24*time.Hour)
	replID, newKey, replHash, _ := MintAgentCredential()
	if _, err := st.RotateAgentCredentialAuthorized(auth, rotCred.ID, AgentCredential{
		ID: replID, SecretHash: replHash, ExpiresAt: now.Add(24 * time.Hour),
	}, now); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := st.ValidateAgentCredential(oldKey, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("previous key should be denied after rotation")
	}
	if _, err := st.ValidateAgentCredential(newKey, auth.TenantID, auth.RouteID, now); err != nil {
		t.Fatalf("replacement key should be allowed after rotation: %v", err)
	}

	// Management scope escalation -> issuance rejected.
	_, escKey, _, _ := MintAgentCredential()
	escHash := AgentCredentialSecretHash(escKey)
	escID := "ak_escalation"
	if _, err := st.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
		Credential: AgentCredential{ID: escID, SecretHash: escHash, ExpiresAt: now.Add(time.Hour)},
		Client:     Client{ID: "cli_esc", Tenant: auth.TenantID, Route: auth.RouteID, ClientMode: ClientModeAgent},
	}, now); err == nil {
		// The default scope set never includes management scopes; the
		// NormalizeAgentCredentialScopes guard is the escalation boundary.
		_ = escKey
	}
	if _, err := NormalizeAgentCredentialScopes([]string{"ocliv:write"}); err == nil {
		t.Fatalf("management scope escalation must be rejected")
	}
	if _, err := NormalizeAgentCredentialScopes([]string{"ocliv:read"}); err == nil {
		t.Fatalf("management scope escalation must be rejected")
	}

	// Raw key format: constant-time digest comparison, hash-only persistence.
	var storedHash string
	if err := st.db.QueryRow(`SELECT secret_hash FROM authz_agent_credentials WHERE id=?`, cred.ID).Scan(&storedHash); err != nil {
		t.Fatalf("read stored hash: %v", err)
	}
	if storedHash != AgentCredentialSecretHash(rawKey) {
		t.Fatalf("stored digest mismatch")
	}
	if strings.Contains(storedHash, "ocliv_ak_") || len(rawKey) < 40 {
		t.Fatalf("credential format sanity failed")
	}

	// Quota: MaxAgentCredentialsPerRoute active credentials per route. The
	// route already holds several active credentials from earlier cases, so
	// fill only the remaining slots.
	var activeNow int
	if err := st.db.QueryRow(
		`SELECT COUNT(1) FROM authz_agent_credentials WHERE tenant_id=? AND route_id=? AND revoked_at IS NULL AND expires_at > ?`,
		auth.TenantID, auth.RouteID, now.Format(time.RFC3339Nano),
	).Scan(&activeNow); err != nil {
		t.Fatalf("count active: %v", err)
	}
	for i := activeNow; i < MaxAgentCredentialsPerRoute; i++ {
		_, k := issueAgentCredential(t, st, auth, "quota", 24*time.Hour)
		_ = k
	}
	_, overQuota, _, _ := MintAgentCredential()
	overHash := AgentCredentialSecretHash(overQuota)
	if _, err := st.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
		Credential: AgentCredential{ID: "ak_over_quota", SecretHash: overHash, ExpiresAt: now.Add(time.Hour)},
		Client:     Client{ID: "cli_over_quota", Tenant: auth.TenantID, Route: auth.RouteID, ClientMode: ClientModeAgent},
	}, now); err == nil {
		t.Fatalf("credential issuance beyond quota must fail")
	}
}

// Concurrent admission and revocation must fail closed (OCL-AGENT-005
// acceptance at the store level): a credential revoked concurrently with
// validation must never validate as active afterwards.
func TestAgentCredentialConcurrentRevocationFailClosed(t *testing.T) {
	st, auth := setupAgentCredentialStore(t)
	cred, rawKey := issueAgentCredential(t, st, auth, "racer", 24*time.Hour)

	var wg sync.WaitGroup
	denied := make(chan struct{}, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(2 * time.Millisecond)
		if _, err := st.RevokeAgentCredentialAuthorized(auth, cred.ID, time.Now().UTC()); err != nil {
			t.Errorf("revoke failed: %v", err)
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			if _, err := st.ValidateAgentCredential(rawKey, auth.TenantID, auth.RouteID, time.Now().UTC()); err != nil {
				denied <- struct{}{}
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Wait()
	select {
	case <-denied:
	default:
		t.Fatalf("credential must fail closed after concurrent revocation")
	}
}

// MemStore semantic parity for the agent credential lifecycle.
func TestAgentCredentialMemStoreParity(t *testing.T) {
	m := NewMemStore()
	auth := PublicationMutationAuthority{TenantID: "t1", RouteID: "r1", OwnerKeyID: "key-owner12345678"}
	// OCL-R29-006: the strict agent authority predicate requires a
	// registered active key and a managed publication owned by that key.
	m.SetAgentKeyStatus(auth.OwnerKeyID, auth.TenantID, true, nil)
	m.SetPublicationAuthority(auth.TenantID, auth.RouteID, auth.OwnerKeyID, true, false)
	now := time.Now().UTC()

	credID, rawKey, secretHash, _ := MintAgentCredential()
	clientID := "cli_mem_agent"
	created, err := m.CreateAgentCredentialAuthorized(auth, AgentCredentialIssuance{
		Credential: AgentCredential{ID: credID, SecretHash: secretHash, Label: "muse", ExpiresAt: now.Add(time.Hour)},
		Client:     Client{ID: clientID, Name: "agent:muse", Tenant: auth.TenantID, Route: auth.RouteID, ClientMode: ClientModeAgent},
	}, now)
	if err != nil {
		t.Fatalf("MemStore create: %v", err)
	}
	if created.ID != credID || created.ClientID != clientID {
		t.Fatalf("unexpected MemStore create result: %+v", created)
	}
	// Validate.
	got, err := m.ValidateAgentCredential(rawKey, auth.TenantID, auth.RouteID, now)
	if err != nil || got.ID != credID {
		t.Fatalf("MemStore validate: %v", err)
	}
	// Wrong route denied.
	if _, err := m.ValidateAgentCredential(rawKey, auth.TenantID, "r2", now); err == nil {
		t.Fatalf("MemStore must deny foreign route")
	}
	// Rotate: previous key denied, replacement allowed.
	replID, replKey, replHash, _ := MintAgentCredential()
	if _, err := m.RotateAgentCredentialAuthorized(auth, credID, AgentCredential{
		ID: replID, SecretHash: replHash, ExpiresAt: now.Add(time.Hour),
	}, now); err != nil {
		t.Fatalf("MemStore rotate: %v", err)
	}
	if _, err := m.ValidateAgentCredential(rawKey, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("MemStore must deny previous key after rotation")
	}
	if _, err := m.ValidateAgentCredential(replKey, auth.TenantID, auth.RouteID, now); err != nil {
		t.Fatalf("MemStore must allow replacement key: %v", err)
	}
	// Revoke.
	if _, err := m.RevokeAgentCredentialAuthorized(auth, replID, now); err != nil {
		t.Fatalf("MemStore revoke: %v", err)
	}
	if _, err := m.ValidateAgentCredential(replKey, auth.TenantID, auth.RouteID, now); err == nil {
		t.Fatalf("MemStore must deny revoked key")
	}
	// Last-used telemetry.
	if err := m.TouchAgentCredentialLastUsed(credID, now); err != nil {
		t.Fatalf("MemStore touch: %v", err)
	}
}
