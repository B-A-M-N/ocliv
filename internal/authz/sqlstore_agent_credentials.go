package authz

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// MaxAgentCredentialsPerRoute bounds outstanding (unrevoked, unexpired)
// credentials per (tenant, route) so a compromised owner key cannot mint an
// unbounded credential fleet (OCL-AGENT-003).
const MaxAgentCredentialsPerRoute = 64

// MaxAgentCredentialLabel bounds the operator-facing label length.
const MaxAgentCredentialLabel = 64

func scanAgentCredentialRow(scan func(dest ...any) error) (*AgentCredential, error) {
	var c AgentCredential
	var createdStr, expiresStr string
	var revokedStr, usedStr sql.NullString
	if err := scan(&c.ID, &c.ClientID, &c.TenantID, &c.RouteID, &c.OwnerKeyID,
		&c.Label, &c.SecretHash, &createdStr, &expiresStr, &revokedStr, &usedStr); err != nil {
		return nil, err
	}
	// Authorization-critical timestamps are strict (OCL-R28-007): a
	// malformed created_at, expires_at, or revocation stamp is a corrupt
	// record, never a silent zero value that the expiry predicate would
	// read as unlimited authority.
	createdAt, err := time.Parse(time.RFC3339Nano, createdStr)
	if err != nil || createdAt.IsZero() {
		return nil, fmt.Errorf("%w: created_at %q", ErrCorruptAgentCredential, createdStr)
	}
	c.CreatedAt = createdAt
	expiresAt, err := time.Parse(time.RFC3339Nano, expiresStr)
	if err != nil || expiresAt.IsZero() {
		return nil, fmt.Errorf("%w: expires_at %q", ErrCorruptAgentCredential, expiresStr)
	}
	c.ExpiresAt = expiresAt
	if revokedStr.Valid && revokedStr.String != "" {
		t, err := time.Parse(time.RFC3339Nano, revokedStr.String)
		if err != nil || t.IsZero() {
			return nil, fmt.Errorf("%w: revoked_at %q", ErrCorruptAgentCredential, revokedStr.String)
		}
		c.RevokedAt = &t
	}
	// Last-used is optional telemetry: a malformed stamp never affects
	// authorization, so it is ignored.
	if usedStr.Valid && usedStr.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, usedStr.String); err == nil {
			c.LastUsedAt = &t
		}
	}
	return &c, nil
}

const agentCredentialColumns = `id, client_id, tenant_id, route_id, owner_key_id,
	label, secret_hash, created_at, expires_at, revoked_at, last_used_at`

// AgentCredentialIssuance carries the fully specified new credential plus the
// agent client identity it must be created with, atomically (OCL-AGENT-003).
// Client mode "agent" plus grant provenance "agent_credential" keep the
// identity from ever falling through to public/confidential OAuth behavior.

// AgentCredentialCreateRequest is the shared operator-facing issuance
// request (CLI, Control Center, relay management API, OCL-R29-003). The
// pointer TTL distinguishes an omitted lifetime (relay default) from an
// explicitly supplied value (validated as-is — explicit 0/negative/sub-
// minimum/oversized are rejected, never defaulted).
type AgentCredentialCreateRequest struct {
	Label         string `json:"label"`
	TTLSeconds    *int64 `json:"ttl_seconds,omitempty"`
	ExpiresInDays *int64 `json:"expires_in_days,omitempty"`
}

// AgentCredentialRotateRequest is the shared rotation request; the same
// omitted-vs-explicit TTL contract applies.
type AgentCredentialRotateRequest struct {
	TTLSeconds    *int64 `json:"ttl_seconds,omitempty"`
	ExpiresInDays *int64 `json:"expires_in_days,omitempty"`
}

type AgentCredentialIssuance struct {
	Credential AgentCredential
	Client     Client
}

// AgentCredentialRotationResult describes a committed rotation: the previous
// credential is revoked and the replacement inserted in ONE transaction.
type AgentCredentialRotationResult struct {
	PreviousID       string
	PreviousClientID string
	Replacement      *AgentCredential
	TenantID         string
	RouteID          string
}

// verifyAgentCredentialOwnerInTx reuses the transaction-aware publication
// ownership validation: the issuing key must still be active and must still
// own the publication (OCL-AGENT-003). Unlike the generic authority helper,
// agent credential mutations NEVER accept an empty owner key — the generic
// helper's empty-owner exception exists for internal operations and must not
// be inherited here (OCL-R28-009).
//
// Ownership alone is SUFFICIENT for revoking existing credentials
// (OCL-R30-004): an operator must not lose the ability to revoke a
// credential merely because a publication's ingress profile changed.
func verifyAgentCredentialOwnerInTx(tx *sql.Tx, auth PublicationMutationAuthority) error {
	if strings.TrimSpace(auth.OwnerKeyID) == "" {
		return fmt.Errorf("%w: issuing owner key required for agent credential", ErrAuthorityRevoked)
	}
	return verifyPublicationAuthorityInTx(tx, auth)
}

// PublicationProfileManagedOAuth is the canonical managed MCP ingress
// profile stored in mcp_publications.profile (OCL-R30-004). The relay's
// ingressProfileManaged constant reuses this value so no second string
// literal exists.
const PublicationProfileManagedOAuth = "managed-oauth"

// verifyAgentCredentialIssuanceEligibilityInTx verifies inside the mutation
// transaction that the publication is ELIGIBLE for NEW agent credentials
// (OCL-R30-004): it must use managed MCP ingress, where the relay is the
// Authorization Server and managed bearer authentication is meaningful.
// Applied to create and rotate only — revocation requires ownership alone.
func verifyAgentCredentialIssuanceEligibilityInTx(tx *sql.Tx, auth PublicationMutationAuthority) error {
	var profile string
	err := tx.QueryRow(
		`SELECT profile FROM mcp_publications WHERE route_id=? AND tenant_id=? AND owner_key_id=? AND revoked_at IS NULL`,
		auth.RouteID, auth.TenantID, auth.OwnerKeyID,
	).Scan(&profile)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: route %q", ErrPublicationNotFound, auth.RouteID)
	}
	if err != nil {
		return fmt.Errorf("%w: verify publication ingress profile: %v", ErrStoreFault, err)
	}
	if profile != PublicationProfileManagedOAuth {
		return fmt.Errorf("%w: publication %q does not use managed MCP ingress", ErrInvalidInput, auth.RouteID)
	}
	return nil
}

// CreateAgentCredentialAuthorized atomically creates the agent credential,
// its dedicated agent client identity, and its publication grant in ONE
// transaction (OCL-AGENT-003). The operation verifies the issuing owner's
// active publisher key, immutable publication ownership, and current scope
// policy, and rejects issuance on routes with an active federated visitor
// policy — agent API authentication is never a bypass for federated
// publications. Ordinary DCR never reaches this path.
func (s *SQLStore) CreateAgentCredentialAuthorized(auth PublicationMutationAuthority, iss AgentCredentialIssuance, now time.Time) (*AgentCredential, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	c := iss.Credential
	if c.ID == "" || c.SecretHash == "" {
		return nil, fmt.Errorf("%w: agent credential id and secret_hash required", ErrInvalidInput)
	}
	if strings.TrimSpace(auth.OwnerKeyID) == "" {
		return nil, fmt.Errorf("%w: issuing owner key required for agent credential", ErrAuthorityRevoked)
	}
	if c.ExpiresAt.IsZero() || !c.ExpiresAt.After(now) {
		return nil, fmt.Errorf("%w: agent credential expiry must be in the future", ErrInvalidInput)
	}
	if c.ExpiresAt.Sub(now) > MaxAgentCredentialTTL {
		return nil, fmt.Errorf("%w: agent credential exceeds maximum lifetime (%s)", ErrInvalidInput, MaxAgentCredentialTTL)
	}
	scopes, err := NormalizeAgentCredentialScopes(nil)
	if err != nil {
		return nil, err
	}
	client := iss.Client
	if client.ID == "" || client.Tenant == "" || client.Route == "" {
		return nil, fmt.Errorf("%w: agent client identity required", ErrInvalidInput)
	}
	if client.ClientMode != ClientModeAgent {
		return nil, fmt.Errorf("%w: agent credential requires client mode %q", ErrInvalidInput, ClientModeAgent)
	}
	if client.Tenant != auth.TenantID || client.Route != auth.RouteID {
		return nil, fmt.Errorf("%w: agent client identity must bind the publication's tenant and route", ErrInvalidInput)
	}
	label := strings.TrimSpace(c.Label)
	if len(label) > MaxAgentCredentialLabel {
		return nil, fmt.Errorf("%w: agent credential label too long", ErrInvalidInput)
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("%w: begin create agent credential tx: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()

	if err := verifyAgentCredentialOwnerInTx(tx, auth); err != nil {
		return nil, err
	}
	// Issuance eligibility (OCL-R30-004): managed MCP ingress profile
	// required for NEW credentials; revocation paths below require
	// ownership alone.
	if err := verifyAgentCredentialIssuanceEligibilityInTx(tx, auth); err != nil {
		return nil, err
	}
	// Federated routes: reject issuance (initial policy decision,
	// OCL-AGENT-003).
	var fedCount int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_visitor_policies
		 WHERE tenant_id=? AND route_id=? AND mode='federated' AND enabled=1 AND revoked_at IS NULL`,
		auth.TenantID, auth.RouteID,
	).Scan(&fedCount); err != nil {
		return nil, fmt.Errorf("%w: check visitor auth policy: %v", ErrStoreFault, err)
	}
	if fedCount > 0 {
		return nil, fmt.Errorf("%w: agent credentials are prohibited on federated route", ErrFederatedPolicyRequired)
	}
	// Scope ceiling against the CURRENT publication policy.
	pubPol, err := loadPublicationPolicyInTx(tx, auth.TenantID, auth.RouteID)
	if err != nil {
		return nil, err
	}
	if ok, bad := ScopeSubset(scopes, pubPol.EffectiveAllowedScopes()); !ok {
		return nil, fmt.Errorf("%w: agent scope %q exceeds publication authority policy", ErrInvalidInput, bad)
	}
	// Quota.
	var activeCount int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_agent_credentials
		 WHERE tenant_id=? AND route_id=? AND revoked_at IS NULL AND expires_at > ?`,
		auth.TenantID, auth.RouteID, now.UTC().Format(time.RFC3339Nano),
	).Scan(&activeCount); err != nil {
		return nil, fmt.Errorf("%w: count agent credentials: %v", ErrStoreFault, err)
	}
	if activeCount >= MaxAgentCredentialsPerRoute {
		return nil, ErrAgentCredentialQuota
	}
	// OCL-R29-011: agent identities share the route's OAuth client
	// inventory. Each issuance reserves one client slot in the SAME
	// transaction, so accumulated agent identities cannot silently displace
	// interactive client registration — and vice versa. Revoked agent
	// clients keep their slot (tombstone semantics), matching the
	// interactive path's accounting.
	var clientCount int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_clients WHERE tenant_id=? AND route_id=?`,
		auth.TenantID, auth.RouteID,
	).Scan(&clientCount); err != nil {
		return nil, fmt.Errorf("%w: count route clients: %v", ErrStoreFault, err)
	}
	if clientCount >= MaxClientsPerRoute {
		return nil, fmt.Errorf("%w: route client inventory full (agent identities share the OAuth client quota)", ErrClientQuota)
	}
	nowStr := now.UTC().Format(time.RFC3339Nano)
	// 1. Agent client identity. Client mode "agent" never falls through to
	//    public/confidential OAuth behavior.
	if _, err := tx.Exec(
		`INSERT INTO authz_clients(id, name, redirect_uris, created_at, tenant_id, route_id, client_secret_hash, client_mode, refresh_policy)
		 VALUES(?,?,?,?,?,?,'',?,'')`,
		client.ID, client.Name, "[]", nowStr, client.Tenant, client.Route, ClientModeAgent,
	); err != nil {
		return nil, fmt.Errorf("%w: insert agent client: %v", ErrStoreFault, err)
	}
	// 2. Publication grant with agent_credential provenance and the
	//    validated scope ceiling.
	if _, err := tx.Exec(
		`INSERT INTO authz_grants(client_id, tenant_id, route_id, status, created_at, updated_at, skip_pairing, auth_method, allowed_scopes)
		 VALUES(?,?,?,?,?,?,0,?,?)`,
		client.ID, client.Tenant, client.Route, string(GrantActive), nowStr, nowStr,
		GrantMethodAgentCredential, strings.Join(scopes, " "),
	); err != nil {
		return nil, fmt.Errorf("%w: insert agent grant: %v", ErrStoreFault, err)
	}
	// 3. The credential row (hash only).
	if _, err := tx.Exec(
		`INSERT INTO authz_agent_credentials(id, client_id, tenant_id, route_id, owner_key_id, label, secret_hash, created_at, expires_at)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		c.ID, client.ID, auth.TenantID, auth.RouteID, auth.OwnerKeyID, label,
		c.SecretHash, nowStr, c.ExpiresAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return nil, fmt.Errorf("%w: insert agent credential: %v", ErrStoreFault, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("%w: commit create agent credential: %v", ErrStoreFault, err)
	}
	out := c
	out.TenantID = auth.TenantID
	out.RouteID = auth.RouteID
	out.OwnerKeyID = auth.OwnerKeyID
	out.Label = label
	out.ClientID = client.ID
	out.CreatedAt = now.UTC()
	return &out, nil
}

// GetAgentCredential reads one credential scoped to (tenant, route).
func (s *SQLStore) GetAgentCredential(id, tenant, route string) (*AgentCredential, error) {
	row := s.db.QueryRow(
		`SELECT `+agentCredentialColumns+`
		 FROM authz_agent_credentials WHERE id=? AND tenant_id=? AND route_id=?`,
		id, tenant, route,
	)
	c, err := scanAgentCredentialRow(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAgentCredentialNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("authz: get agent credential: %w", err)
	}
	return c, nil
}

// ListAgentCredentials lists credentials for (tenant, route), newest first.
func (s *SQLStore) ListAgentCredentials(tenant, route string) ([]AgentCredential, error) {
	rows, err := s.db.Query(
		`SELECT `+agentCredentialColumns+`
		 FROM authz_agent_credentials WHERE tenant_id=? AND route_id=?
		 ORDER BY created_at DESC`,
		tenant, route,
	)
	if err != nil {
		return nil, fmt.Errorf("authz: list agent credentials: %w", err)
	}
	defer rows.Close()
	out := []AgentCredential{}
	for rows.Next() {
		c, err := scanAgentCredentialRow(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("authz: scan agent credential: %w", err)
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// RevokeAgentCredentialAuthorized atomically revokes exactly ONE credential
// (OCL-R28-005): the client identity and grant survive so a rotated
// successor credential keeps working, and revoking a historical credential
// is an idempotent no-op on the identity. Full agent-identity withdrawal
// uses RevokeAgentIdentityAuthorized. The caller invalidates live streams
// only after Commit.
func (s *SQLStore) RevokeAgentCredentialAuthorized(auth PublicationMutationAuthority, credentialID string, now time.Time) (*AgentCredentialRotationResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("%w: begin revoke agent credential tx: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()
	if err := verifyAgentCredentialOwnerInTx(tx, auth); err != nil {
		return nil, err
	}
	var clientID string
	err = tx.QueryRow(
		`SELECT client_id FROM authz_agent_credentials WHERE id=? AND tenant_id=? AND route_id=?`,
		credentialID, auth.TenantID, auth.RouteID,
	).Scan(&clientID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAgentCredentialNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("%w: lookup agent credential: %v", ErrStoreFault, err)
	}
	nowStr := now.UTC().Format(time.RFC3339Nano)
	res, err := tx.Exec(
		`UPDATE authz_agent_credentials SET revoked_at=? WHERE id=? AND tenant_id=? AND route_id=? AND revoked_at IS NULL`,
		nowStr, credentialID, auth.TenantID, auth.RouteID,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: revoke agent credential: %v", ErrStoreFault, err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		// Idempotent no-op: the credential was already revoked (historical
		// key revoke after rotation). The client/grant are untouched.
		return &AgentCredentialRotationResult{
			PreviousID:       credentialID,
			PreviousClientID: clientID,
			TenantID:         auth.TenantID,
			RouteID:          auth.RouteID,
		}, nil
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("%w: commit revoke agent credential: %v", ErrStoreFault, err)
	}
	return &AgentCredentialRotationResult{
		PreviousID:       credentialID,
		PreviousClientID: clientID,
		TenantID:         auth.TenantID,
		RouteID:          auth.RouteID,
	}, nil
}

// RevokeAgentIdentityAuthorized withdraws the ENTIRE agent identity
// (OCL-R28-005): every credential belonging to the agent client, the client
// itself, its grant, and its refresh tokens die together in ONE transaction.
// This is the operation an operator uses to remove an agent altogether; it
// maps to the existing client-authority revocation mechanism and the relay
// invalidates all client streams after Commit.
func (s *SQLStore) RevokeAgentIdentityAuthorized(auth PublicationMutationAuthority, clientID string, now time.Time) (*ClientRevocationResult, error) {
	// OCL-R29-006: the AGENT identity-revocation entry point enforces the
	// strict agent ownership predicate (nonempty active owner key that still
	// owns the publication) before delegating to the canonical client
	// revocation, which revokes the client, grant, refresh tokens, and —
	// for agent-mode clients — every bound agent credential in one tx.
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("%w: begin agent identity revoke: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()
	if err := verifyAgentCredentialOwnerInTx(tx, auth); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("%w: commit agent authority verify: %v", ErrStoreFault, err)
	}
	return s.RevokeClientAuthority(auth, clientID)
}

// RotateAgentCredentialAuthorized atomically revokes the previous credential
// and inserts the replacement in ONE transaction (OCL-AGENT-005). Rotation
// is scoped to exactly one credential: the stable agent client identity,
// tenant, route, label, and issuing-authority relationship are preserved
// (OCL-R28-006 — there is no newClientID parameter; a secret rotation never
// re-binds identity). The existing client and grant are validated
// transactionally BEFORE the previous credential is revoked: a revoked
// identity or a grant that no longer holds the agent access scope cannot be
// rotated. An expired credential MAY be replaced by its authorized owner
// while the identity remains authorized. If the replacement insert fails
// the previous credential stays valid. The caller invalidates live streams
// authenticated by the PREVIOUS credential only after Commit.
func (s *SQLStore) RotateAgentCredentialAuthorized(
	auth PublicationMutationAuthority,
	previousID string,
	replacement AgentCredential,
	now time.Time,
) (*AgentCredentialRotationResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if replacement.ID == "" || replacement.SecretHash == "" {
		return nil, fmt.Errorf("%w: replacement agent credential id and secret_hash required", ErrInvalidInput)
	}
	if replacement.ExpiresAt.IsZero() || !replacement.ExpiresAt.After(now) {
		return nil, fmt.Errorf("%w: replacement agent credential expiry must be in the future", ErrInvalidInput)
	}
	if replacement.ExpiresAt.Sub(now) > MaxAgentCredentialTTL {
		return nil, fmt.Errorf("%w: replacement agent credential exceeds maximum lifetime", ErrInvalidInput)
	}
	label := strings.TrimSpace(replacement.Label)
	if len(label) > MaxAgentCredentialLabel {
		return nil, fmt.Errorf("%w: agent credential label too long", ErrInvalidInput)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("%w: begin rotate agent credential tx: %v", ErrStoreFault, err)
	}
	defer tx.Rollback()
	if err := verifyAgentCredentialOwnerInTx(tx, auth); err != nil {
		return nil, err
	}
	// Rotation mints a NEW credential: issuance eligibility applies
	// (OCL-R30-004).
	if err := verifyAgentCredentialIssuanceEligibilityInTx(tx, auth); err != nil {
		return nil, err
	}
	// Rotation must respect the same federated-route prohibition as
	// issuance (OCL-AGENT-003): a route that gains an active federated
	// visitor policy after issuance cannot mint fresh agent credentials.
	var fedCount int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_visitor_policies
		 WHERE tenant_id=? AND route_id=? AND mode='federated' AND enabled=1 AND revoked_at IS NULL`,
		auth.TenantID, auth.RouteID,
	).Scan(&fedCount); err != nil {
		return nil, fmt.Errorf("%w: check visitor auth policy: %v", ErrStoreFault, err)
	}
	if fedCount > 0 {
		return nil, fmt.Errorf("%w: agent credentials are prohibited on federated route", ErrFederatedPolicyRequired)
	}
	var prevClientID, prevLabel string
	var prevCreatedAt, prevExpires, prevRevoked sql.NullString
	err = tx.QueryRow(
		`SELECT client_id, label, created_at, expires_at, revoked_at FROM authz_agent_credentials WHERE id=? AND tenant_id=? AND route_id=?`,
		previousID, auth.TenantID, auth.RouteID,
	).Scan(&prevClientID, &prevLabel, &prevCreatedAt, &prevExpires, &prevRevoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAgentCredentialNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("%w: lookup agent credential for rotate: %v", ErrStoreFault, err)
	}
	// Strict authorization-critical decoding of the previous credential
	// (OCL-R29-004 phase-B item 9): a malformed persisted record must deny
	// rotation instead of being silently repaired by issuing a replacement.
	prevCred := AgentCredential{ID: previousID, ClientID: prevClientID}
	if t, perr := time.Parse(time.RFC3339Nano, prevCreatedAt.String); perr != nil || t.IsZero() {
		return nil, fmt.Errorf("%w: previous created_at %q", ErrCorruptAgentCredential, prevCreatedAt.String)
	}
	prevExp, perr := time.Parse(time.RFC3339Nano, prevExpires.String)
	if perr != nil || prevExp.IsZero() {
		return nil, fmt.Errorf("%w: previous expires_at %q", ErrCorruptAgentCredential, prevExpires.String)
	}
	prevCred.ExpiresAt = prevExp
	if prevRevoked.Valid && prevRevoked.String != "" {
		prevRev, rerr := time.Parse(time.RFC3339Nano, prevRevoked.String)
		if rerr != nil || prevRev.IsZero() {
			return nil, fmt.Errorf("%w: previous revoked_at %q", ErrCorruptAgentCredential, prevRevoked.String)
		}
		prevCred.RevokedAt = &prevRev
	}
	if label == "" {
		// Preserve the previous label within the transaction; the caller
		// does not need to re-supply it (OCL-R28-006).
		label = prevLabel
	}
	// Validate the existing agent identity BEFORE revoking the previous
	// credential (OCL-R28-006): revoked identity or withdrawn scope ceiling
	// rejects rotation; an expired-but-unrevoked credential may still be
	// replaced by its authorized owner.
	if err := validateAgentIdentityInTx(tx, prevClientID, auth, now); err != nil {
		return nil, err
	}
	// Active-credential quota uses the PROJECTED inventory (OCL-R29-005):
	// an expired credential is not in the active count, so rotating it at
	// capacity would otherwise mint an additional active credential without
	// removing one. Evaluated within the same transaction.
	var activeCount int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_agent_credentials
		 WHERE tenant_id=? AND route_id=? AND revoked_at IS NULL AND expires_at > ?`,
		auth.TenantID, auth.RouteID, now.UTC().Format(time.RFC3339Nano),
	).Scan(&activeCount); err != nil {
		return nil, fmt.Errorf("%w: count agent credentials for rotate: %v", ErrStoreFault, err)
	}
	projected := activeCount + 1
	if prevCred.Active(now) {
		projected--
	}
	if projected > MaxAgentCredentialsPerRoute {
		return nil, ErrAgentCredentialQuota
	}
	nowStr := now.UTC().Format(time.RFC3339Nano)
	// Single-successor invariant (OCL-AGENT-005): only the first concurrent
	// rotation of a credential succeeds. The UPDATE matches only when the
	// previous credential is still unrevoked; a second in-flight rotation
	// observes RowsAffected=0 and fails instead of minting a second valid
	// successor.
	res, err := tx.Exec(
		`UPDATE authz_agent_credentials SET revoked_at=? WHERE id=? AND tenant_id=? AND route_id=? AND revoked_at IS NULL`,
		nowStr, previousID, auth.TenantID, auth.RouteID,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: revoke previous agent credential: %v", ErrStoreFault, err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return nil, fmt.Errorf("%w: agent credential already rotated or revoked", ErrAgentCredentialNotFound)
	}
	// Reuse the same agent client identity; only the credential changes, so
	// audit attribution and grant provenance remain stable.
	if _, err := tx.Exec(
		`INSERT INTO authz_agent_credentials(id, client_id, tenant_id, route_id, owner_key_id, label, secret_hash, created_at, expires_at)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		replacement.ID, prevClientID, auth.TenantID, auth.RouteID, auth.OwnerKeyID, label,
		replacement.SecretHash, nowStr, replacement.ExpiresAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return nil, fmt.Errorf("%w: insert replacement agent credential: %v", ErrStoreFault, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("%w: commit rotate agent credential: %v", ErrStoreFault, err)
	}
	out := replacement
	out.ClientID = prevClientID
	out.TenantID = auth.TenantID
	out.RouteID = auth.RouteID
	out.OwnerKeyID = auth.OwnerKeyID
	out.Label = label
	out.CreatedAt = now.UTC()
	return &AgentCredentialRotationResult{
		PreviousID:       previousID,
		PreviousClientID: prevClientID,
		Replacement:      &out,
		TenantID:         auth.TenantID,
		RouteID:          auth.RouteID,
	}, nil
}

// validateAgentIdentityInTx enforces the live agent-identity predicate
// inside an open transaction (OCL-R28-006): agent client mode, active
// client, active grant with agent_credential provenance, and the agent
// access scope still within grant and publication scope ceilings. An
// expired credential does NOT block rotation; a revoked identity or
// withdrawn scope does.
func validateAgentIdentityInTx(tx *sql.Tx, clientID string, auth PublicationMutationAuthority, now time.Time) error {
	var clientMode string
	var clientRevoked sql.NullString
	err := tx.QueryRow(
		`SELECT client_mode, revoked_at FROM authz_clients WHERE id=? AND tenant_id=? AND route_id=?`,
		clientID, auth.TenantID, auth.RouteID,
	).Scan(&clientMode, &clientRevoked)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: agent client %q is unknown", ErrAgentCredentialNotFound, clientID)
	}
	if err != nil {
		return fmt.Errorf("%w: lookup agent client for rotate: %v", ErrStoreFault, err)
	}
	if clientMode != ClientModeAgent {
		return fmt.Errorf("%w: client %q is not an agent identity", ErrInvalidInput, clientID)
	}
	if clientRevoked.Valid {
		return fmt.Errorf("%w: agent client %q is revoked", ErrAgentCredentialRevoked, clientID)
	}
	var grantStatus, grantMethod, grantScopes string
	err = tx.QueryRow(
		`SELECT status, auth_method, allowed_scopes FROM authz_grants
		 WHERE client_id=? AND tenant_id=? AND route_id=?`,
		clientID, auth.TenantID, auth.RouteID,
	).Scan(&grantStatus, &grantMethod, &grantScopes)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: agent grant for client %q is missing", ErrAgentCredentialNotFound, clientID)
	}
	if err != nil {
		return fmt.Errorf("%w: lookup agent grant for rotate: %v", ErrStoreFault, err)
	}
	if grantStatus != string(GrantActive) {
		return fmt.Errorf("%w: agent grant is %q", ErrAgentCredentialRevoked, grantStatus)
	}
	if grantMethod != GrantMethodAgentCredential {
		return fmt.Errorf("%w: agent grant provenance is %q", ErrInvalidInput, grantMethod)
	}
	grant := &Grant{ClientID: clientID, Tenant: auth.TenantID, Route: auth.RouteID, Status: GrantActive, Provenance: GrantProvenance{Method: grantMethod}}
	grant.AllowedScopes = ParseScopeString(grantScopes)
	if ok, bad := ScopeSubset([]string{AgentAccessScope}, grant.EffectiveAllowedScopes()); !ok {
		return fmt.Errorf("%w: agent scope %q no longer within grant authority", ErrAgentCredentialRevoked, bad)
	}
	pubPol, err := loadPublicationPolicyInTx(tx, auth.TenantID, auth.RouteID)
	if err != nil {
		return err
	}
	if err := ValidateScopeAuthority(AgentAccessScope, grant, pubPol); err != nil {
		return fmt.Errorf("%w: agent scope authority withdrawn: %v", ErrAgentCredentialRevoked, err)
	}
	return nil
}

// ValidateAgentCredential performs the agent admission predicate for one
// presented raw key against one exact (tenant, route) (OCL-AGENT-004).
// Every check must pass; any failure denies admission and the caller MUST
// NOT fall back to an alternative credential verifier.
func (s *SQLStore) ValidateAgentCredential(rawKey, tenant, route string, now time.Time) (*AgentCredential, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !IsAgentKeyFormat(rawKey) {
		return nil, fmt.Errorf("%w: not an agent key", ErrInvalidInput)
	}
	presentedHash := AgentCredentialSecretHash(rawKey)
	// Select by credential ID parsed from the key (constant-time digest
	// comparison in VerifyAgentKeyDigest then governs admission — the
	// secret_hash column is UNIQUE but not the lookup key, so the presented
	// digest is actually compared, not assumed).
	credID := AgentKeyCredentialID(rawKey)
	row := s.db.QueryRow(
		`SELECT `+agentCredentialColumns+`
		 FROM authz_agent_credentials WHERE id=? AND tenant_id=? AND route_id=?`,
		credID, tenant, route,
	)
	c, err := scanAgentCredentialRow(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAgentCredentialNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("authz: validate agent credential: %w", err)
	}
	if !VerifyAgentKeyDigest(presentedHash, c.SecretHash) {
		return nil, ErrAgentCredentialNotFound
	}
	if c.Revoked() {
		return nil, ErrAgentCredentialRevoked
	}
	if c.Expired(now) {
		return nil, ErrAgentCredentialExpired
	}
	// Client remains active, is an agent-mode identity, and binds this route.
	client, err := s.GetClient(c.ClientID)
	if err != nil || client == nil || client.RevokedAt != nil {
		return nil, fmt.Errorf("authz: agent client %q is revoked or unknown", c.ClientID)
	}
	if client.ClientMode != ClientModeAgent {
		return nil, fmt.Errorf("authz: client %q is not an agent identity", c.ClientID)
	}
	if client.Tenant != tenant || client.Route != route {
		return nil, fmt.Errorf("authz: agent client %q binding mismatch", c.ClientID)
	}
	// Grant remains active with agent_credential provenance.
	grant, err := s.GetGrant(c.ClientID, tenant, route)
	if err != nil {
		return nil, fmt.Errorf("authz: no grant for agent client %q: %w", c.ClientID, err)
	}
	if grant.Status != GrantActive {
		return nil, fmt.Errorf("authz: agent grant is %q", grant.Status)
	}
	if grant.Provenance.Method != GrantMethodAgentCredential {
		return nil, fmt.Errorf("authz: grant provenance %q is not an agent credential grant", grant.Provenance.Method)
	}
	if err := validateGrantPolicyLive(s, grant, tenant, route); err != nil {
		return nil, fmt.Errorf("authz: agent client %q denied: %w", c.ClientID, err)
	}
	// Scope authority (OCL-R28-003): the ONLY scope an agent credential may
	// exercise is AgentAccessScope, validated against the CURRENT
	// publication policy and the grant's EFFECTIVE scope ceiling — a grant
	// pruned to NoGrantScopesSentinel, or one reassigned management scopes
	// through a generic grant-management path, fails closed here.
	pubPol, err := s.GetPublicationPolicy(tenant, route)
	if err != nil {
		return nil, fmt.Errorf("authz: publication policy check: %w", err)
	}
	if err := ValidateScopeAuthority(AgentAccessScope, grant, pubPol); err != nil {
		return nil, fmt.Errorf("authz: agent client %q scope authority denied: %w", c.ClientID, err)
	}
	return c, nil
}

// TouchAgentCredentialLastUsed records bounded last-use telemetry
// (OCL-AGENT-010). The caller throttles invocation so agent authentication
// never introduces per-request SQLite write contention.
func (s *SQLStore) TouchAgentCredentialLastUsed(id string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if _, err := s.db.Exec(
		`UPDATE authz_agent_credentials SET last_used_at=? WHERE id=? AND revoked_at IS NULL`,
		now.UTC().Format(time.RFC3339Nano), id,
	); err != nil {
		return fmt.Errorf("authz: touch agent credential: %w", err)
	}
	return nil
}
