package relay

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/store"
)

// streamFixture holds one registered agent stream whose cancellation can be
// observed through its context and a pipe mirroring the yamux connection.
type streamFixture struct {
	reqID   string
	credID  string
	client  string
	cancel  context.CancelFunc
	pipe    net.Conn
	ctxDone <-chan struct{}
}

// registerAgentStream mimics the forwarder's stream registration for one
// agent credential: same fields, same cancellation contract. Cancellation
// is what the live path uses to close the yamux stream, so observing it is
// observing termination (OCL-R29-013), not just registry bookkeeping.
func registerAgentStream(s *Server, tenant, routeID, reqID, client, credID string) *streamFixture {
	relayEnd, agentEnd := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	s.streams.register(reqID, activeManagedStream{
		tenantID:       tenant,
		routeID:        routeID,
		clientID:       client,
		tokenScope:     authz.AgentAccessScope,
		credentialKind: authz.CredentialAgent,
		credentialID:   credID,
		cancel:         cancel,
		closeConn:      func() { _ = relayEnd.Close() },
	})
	return &streamFixture{
		reqID: reqID, credID: credID, client: client,
		cancel: cancel, pipe: agentEnd, ctxDone: ctx.Done(),
	}
}

// TestAgentActiveStreamTerminationOnRotationAndIdentityRevocation proves the
// active-stream lifecycle matrix (OCL-R29-013): with two independently
// authenticated agent streams open, credential rotation invalidates exactly
// the rotated credential's stream via the committed-invalidation path, the
// unrelated agent's stream survives, and identity revocation kills every
// remaining credential of that agent.
func TestAgentActiveStreamTerminationOnRotationAndIdentityRevocation(t *testing.T) {
	db, err := store.Open(t.TempDir() + "/ocliv.db")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer db.Close()
	db.SQL().SetMaxOpenConns(1)
	mgr, err := newAuthzManager(db)
	if err != nil {
		t.Fatalf("newAuthzManager: %v", err)
	}
	s := &Server{
		db:      db,
		authz:   mgr,
		streams: newStreamRegistry(),
		mcpHost: "edge.test",
		mcpPort: 443,
	}
	st := mgr.Store()
	const tenant, routeID = "t-stream", "rt-stream"
	auth := authz.PublicationMutationAuthority{TenantID: tenant, RouteID: routeID, OwnerKeyID: "key-owner12345678"}
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	if _, err := db.SQL().Exec(`INSERT OR IGNORE INTO tenants(id, status, created_at) VALUES(?,?,?)`, tenant, "active", nowStr); err != nil {
		t.Fatal(err)
	}
	// The publication's owner key FK-targets agent_keys; the mgmt fixture
	// pattern (leases bound to the publication) is not needed here because
	// this test exercises the store + stream registry directly.
	if _, err := db.SQL().Exec(`INSERT INTO agent_keys(id, tenant_id, ed25519_public, status, created_at) VALUES(?,?,?,?,?)`,
		auth.OwnerKeyID, tenant, []byte("pub"), "active", nowStr); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().Exec(
		`INSERT INTO mcp_publications(route_id, external_host, lease_id, profile, pub_name, tenant_id, owner_key_id, created_at, updated_at, verified_at, desired_enabled)
		 VALUES(?,?,NULL,'managed-oauth','agentstream',?,?,?,?,?,1)`,
		routeID, "edge.test", tenant, auth.OwnerKeyID, nowStr, nowStr, nowStr, nowStr); err != nil {
		t.Fatalf("seed publication: %v", err)
	}

	issue := func(label string) (*authz.AgentCredential, string) {
		t.Helper()
		credID, rawKey, hash, merr := authz.MintAgentCredential()
		if merr != nil {
			t.Fatalf("mint: %v", merr)
		}
		created, cerr := st.CreateAgentCredentialAuthorized(auth, authz.AgentCredentialIssuance{
			Credential: authz.AgentCredential{ID: credID, SecretHash: hash, Label: label, ExpiresAt: now.Add(24 * time.Hour)},
			Client:     authz.Client{ID: "cli-stream-" + label, Name: "agent:" + label, Tenant: tenant, Route: routeID, ClientMode: authz.ClientModeAgent},
		}, now)
		if cerr != nil {
			t.Fatalf("issue %s: %v", label, cerr)
		}
		return created, rawKey
	}

	credA, rawA := issue("alpha")
	credB, _ := issue("beta")

	streamA := registerAgentStream(s, tenant, routeID, "req-a", credA.ClientID, credA.ID)
	streamB := registerAgentStream(s, tenant, routeID, "req-b", credB.ClientID, credB.ID)

	// 1. Rotate A: the committed invalidation terminates exactly A's stream.
	rotID, succRaw, rotHash, merr := authz.MintAgentCredential()
	if merr != nil {
		t.Fatalf("mint rotate: %v", merr)
	}
	if _, err := st.RotateAgentCredentialAuthorized(auth, credA.ID, authz.AgentCredential{
		ID: rotID, SecretHash: rotHash, ExpiresAt: now.Add(24 * time.Hour),
	}, now); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	cancelled := s.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
		Kind:         AuthorityMutationAgentCredential,
		TenantID:     tenant,
		RouteID:      routeID,
		ClientID:     credA.ClientID,
		CredentialID: credA.ID,
	})
	if cancelled.CancelledStreams != 1 {
		t.Fatalf("rotation cancelled %d streams, want exactly A's 1", cancelled.CancelledStreams)
	}
	select {
	case <-streamA.ctxDone:
	case <-time.After(2 * time.Second):
		t.Fatal("rotated credential's active stream did not terminate")
	}
	select {
	case <-streamB.ctxDone:
		t.Fatal("unrelated agent's stream was terminated by A's rotation")
	case <-time.After(150 * time.Millisecond):
	}

	// 2. Revoke A's historical (already replaced) credential again: the
	// rotated successor must NOT be affected (idempotent historical revoke).
	if _, err := st.RevokeAgentCredentialAuthorized(auth, credA.ID, now); err != nil {
		t.Fatalf("historical revoke: %v", err)
	}
	// OCL-R30-003: validate the ACTUAL keys, not a garbage string. The
	// historical raw key must fail validation (revoked above); the rotated
	// successor key must still validate.
	if _, err := st.ValidateAgentCredential(rawA, tenant, routeID, now); err == nil {
		t.Fatalf("historical credential key must fail validation after its revocation")
	}
	if _, err := st.ValidateAgentCredential(succRaw, tenant, routeID, now); err != nil {
		t.Fatalf("rotated successor key must still validate after historical revoke: %v", err)
	}

	// 3. Reconnect A with the replacement credential, then revoke A's agent
	// identity: every remaining credential of that agent is denied and its
	// replacement stream terminates while B keeps streaming.
	streamA2 := registerAgentStream(s, tenant, routeID, "req-a2", credA.ClientID, rotID)
	res, err := st.RevokeAgentIdentityAuthorized(auth, credA.ClientID, now)
	if err != nil {
		t.Fatalf("identity revoke: %v", err)
	}
	cancelledID := s.applyCommittedAuthorityInvalidation(AuthorityMutationResult{
		Kind:     AuthorityMutationClientRevoke,
		TenantID: tenant,
		RouteID:  routeID,
		ClientID: credA.ClientID,
	})
	_ = res
	if cancelledID.CancelledStreams != 1 {
		t.Fatalf("identity revocation cancelled %d streams, want exactly the replacement stream", cancelledID.CancelledStreams)
	}
	select {
	case <-streamA2.ctxDone:
	case <-time.After(2 * time.Second):
		t.Fatal("replacement stream did not terminate after identity revocation")
	}
	select {
	case <-streamB.ctxDone:
		t.Fatal("unrelated agent's stream was terminated by A's identity revocation")
	case <-time.After(150 * time.Millisecond):
	}
}
