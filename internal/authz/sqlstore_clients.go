package authz

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// RegisterClient inserts a client. A duplicate id is rejected. The client
// is scoped to the tenant + route it registered through: a public
// registration is never a cross-route identity.
func (s *SQLStore) RegisterClient(c Client) error {
	if c.ID == "" {
		return fmt.Errorf("authz: client id is required")
	}
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return fmt.Errorf("authz: redirect uris: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	mode := c.ClientMode
	if mode == "" {
		mode = "public"
	}
	_, err = s.db.Exec(
		`INSERT INTO authz_clients(id, name, redirect_uris, created_at, tenant_id, route_id, client_secret_hash, client_mode, refresh_policy) VALUES(?,?,?,?,?,?,?,?,?)`,
		c.ID, c.Name, string(uris), now, c.Tenant, c.Route, c.ClientSecretHash, mode, c.RefreshPolicy)
	if err != nil {
		return fmt.Errorf("authz: register client: %w", err)
	}
	return nil
}

// GetClient loads a client. A revoked client is returned with RevokedAt set.
func (s *SQLStore) GetClient(id string) (*Client, error) {
	var (
		c         Client
		uris      string
		createdAt string
		revoked   sql.NullString
	)
	err := s.db.QueryRow(
		`SELECT id, name, redirect_uris, created_at, revoked_at, tenant_id, route_id, client_secret_hash, client_mode, refresh_policy
		 FROM authz_clients WHERE id=?`, id).
		Scan(&c.ID, &c.Name, &uris, &createdAt, &revoked, &c.Tenant, &c.Route, &c.ClientSecretHash, &c.ClientMode, &c.RefreshPolicy)
	if err != nil {
		return nil, fmt.Errorf("authz: get client: %w", err)
	}
	if c.ClientMode == "" {
		c.ClientMode = "public"
	}
	_ = json.Unmarshal([]byte(uris), &c.RedirectURIs)
	if c.RedirectURIs == nil {
		c.RedirectURIs = []string{}
	}
	if t, err := time.Parse(time.RFC3339Nano, createdAt); err == nil {
		c.CreatedAt = t
	}
	if revoked.Valid {
		t, _ := time.Parse(time.RFC3339Nano, revoked.String)
		c.RevokedAt = &t
	}
	return &c, nil
}

// CountClients reports clients registered through one tenant + route.
// Revoked clients still count: their id reservation is permanent.
func (s *SQLStore) CountClients(tenant, route string) (int, error) {
	var n int
	if err := s.db.QueryRow(
		`SELECT COUNT(1) FROM authz_clients WHERE tenant_id=? AND route_id=?`, tenant, route).Scan(&n); err != nil {
		return 0, fmt.Errorf("authz: count clients: %w", err)
	}
	return n, nil
}

// TryRegisterClient atomically enforces the per-route bound and inserts a
// client. If full, it reclaims the oldest unrevoked registration that has
// never received a grant. Granted identities and revoked ID reservations
// are never evicted. The selection, deletion, quota check, and insert share
// one transaction so concurrent DCR requests cannot cross the bound.
func (s *SQLStore) TryRegisterClient(c Client) error {
	if c.ID == "" {
		return fmt.Errorf("authz: client id is required")
	}
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return fmt.Errorf("authz: redirect uris: %w", err)
	}
	createdAt := c.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("authz: register tx: %w", err)
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_clients WHERE tenant_id=? AND route_id=?`,
		c.Tenant, c.Route).Scan(&n); err != nil {
		return fmt.Errorf("authz: count clients: %w", err)
	}
	if n >= MaxClientsPerRoute {
		var victimID string
		err := tx.QueryRow(
			`SELECT c.id FROM authz_clients c
			 WHERE c.tenant_id=? AND c.route_id=? AND c.revoked_at IS NULL
			   AND NOT EXISTS (
			     SELECT 1 FROM authz_grants g
			     WHERE g.client_id=c.id AND g.tenant_id=c.tenant_id AND g.route_id=c.route_id
			       AND g.status IN ('active', 'revoked')
			   )
			 ORDER BY c.created_at ASC, c.id ASC LIMIT 1`,
			c.Tenant, c.Route).Scan(&victimID)
		if err == sql.ErrNoRows {
			return ErrClientQuota
		}
		if err != nil {
			return fmt.Errorf("authz: select oldest unused client: %w", err)
		}
		if _, err := tx.Exec(
			`DELETE FROM authz_grants WHERE client_id=? AND tenant_id=? AND route_id=? AND status='pending'`,
			victimID, c.Tenant, c.Route); err != nil {
			return fmt.Errorf("authz: delete pending grant for evicted client: %w", err)
		}
		res, err := tx.Exec(
			`DELETE FROM authz_clients
			 WHERE id=? AND tenant_id=? AND route_id=? AND revoked_at IS NULL
			   AND NOT EXISTS (
			     SELECT 1 FROM authz_grants g
			     WHERE g.client_id=authz_clients.id
			       AND g.tenant_id=authz_clients.tenant_id
			       AND g.route_id=authz_clients.route_id
			       AND g.status IN ('active', 'revoked')
			   )`,
			victimID, c.Tenant, c.Route)
		if err != nil {
			return fmt.Errorf("authz: evict oldest unused client: %w", err)
		}
		deleted, _ := res.RowsAffected()
		if deleted != 1 {
			return ErrClientQuota
		}
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_clients(id, name, redirect_uris, created_at, tenant_id, route_id, client_secret_hash, client_mode, refresh_policy) VALUES(?,?,?,?,?,?,?,?,?)`,
		c.ID, c.Name, string(uris), createdAt.UTC().Format(time.RFC3339Nano), c.Tenant, c.Route, c.ClientSecretHash, defaultClientMode(c.ClientMode), c.RefreshPolicy); err != nil {
		return fmt.Errorf("authz: register client: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("authz: register commit: %w", err)
	}
	return nil
}
func defaultClientMode(m string) string {
	if m == "" {
		return "public"
	}
	return m
}

// TryRegisterClientWithPendingGrant atomically enforces the per-route quota,
// inserts the client, AND seeds its initial GrantPending row in one transaction.
func (s *SQLStore) TryRegisterClientWithPendingGrant(c Client, tenant, route string) error {
	if c.ID == "" {
		return fmt.Errorf("authz: client id is required")
	}
	if tenant == "" || route == "" {
		return fmt.Errorf("authz: tenant and route are required for pending grant")
	}
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return fmt.Errorf("authz: redirect uris: %w", err)
	}
	createdAt := c.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now()
	}
	nowStr := createdAt.UTC().Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("authz: register tx: %w", err)
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_clients WHERE tenant_id=? AND route_id=?`,
		c.Tenant, c.Route).Scan(&n); err != nil {
		return fmt.Errorf("authz: count clients: %w", err)
	}
	if n >= MaxClientsPerRoute {
		var victimID string
		err := tx.QueryRow(
			`SELECT c.id FROM authz_clients c
			 WHERE c.tenant_id=? AND c.route_id=? AND c.revoked_at IS NULL
			   AND NOT EXISTS (
			     SELECT 1 FROM authz_grants g
			     WHERE g.client_id=c.id AND g.tenant_id=c.tenant_id AND g.route_id=c.route_id
			       AND g.status IN ('active', 'revoked')
			   )
			 ORDER BY c.created_at ASC, c.id ASC LIMIT 1`,
			c.Tenant, c.Route).Scan(&victimID)
		if err == sql.ErrNoRows {
			return ErrClientQuota
		}
		if err != nil {
			return fmt.Errorf("authz: select oldest unused client: %w", err)
		}
		if _, err := tx.Exec(
			`DELETE FROM authz_grants WHERE client_id=? AND tenant_id=? AND route_id=? AND status='pending'`,
			victimID, c.Tenant, c.Route); err != nil {
			return fmt.Errorf("authz: delete pending grant for evicted client: %w", err)
		}
		res, err := tx.Exec(
			`DELETE FROM authz_clients
			 WHERE id=? AND tenant_id=? AND route_id=? AND revoked_at IS NULL
			   AND NOT EXISTS (
			     SELECT 1 FROM authz_grants g
			     WHERE g.client_id=authz_clients.id
			       AND g.tenant_id=authz_clients.tenant_id
			       AND g.route_id=authz_clients.route_id
			       AND g.status IN ('active', 'revoked')
			   )`,
			victimID, c.Tenant, c.Route)
		if err != nil {
			return fmt.Errorf("authz: evict oldest unused client: %w", err)
		}
		deleted, _ := res.RowsAffected()
		if deleted != 1 {
			return ErrClientQuota
		}
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_clients(id, name, redirect_uris, created_at, tenant_id, route_id, client_secret_hash, client_mode, refresh_policy) VALUES(?,?,?,?,?,?,?,?,?)`,
		c.ID, c.Name, string(uris), nowStr, c.Tenant, c.Route, c.ClientSecretHash, defaultClientMode(c.ClientMode), c.RefreshPolicy); err != nil {
		return fmt.Errorf("authz: register client: %w", err)
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_grants(client_id, tenant_id, route_id, status, created_at, updated_at) VALUES(?,?,?,?,?,?)`,
		c.ID, tenant, route, string(GrantPending), nowStr, nowStr); err != nil {
		return fmt.Errorf("authz: seed pending grant: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("authz: register commit: %w", err)
	}
	return nil
}

// TryRegisterClientWithTrustPolicy atomically re-verifies that policyID is
// still active, unrevoked, scoped to (tenant, route), and exact-matching
// c.RedirectURIs inside the SAME SQL transaction that enforces the per-route
// quota, inserts the client, and seeds the ACTIVE direct grant (skip_pairing=1).
// If the policy was revoked concurrently, it rolls back and returns
// ErrTrustPolicyInactive so ServeRegister can fall back to pending registration.
func (s *SQLStore) TryRegisterClientWithTrustPolicy(c Client, tenant, route, policyID string) error {
	if c.ID == "" {
		return fmt.Errorf("authz: client id is required")
	}
	if tenant == "" || route == "" || policyID == "" {
		return ErrTrustPolicyInactive
	}
	if c.Tenant != tenant || c.Route != route {
		return ErrTrustPolicyInactive
	}
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return fmt.Errorf("authz: redirect uris: %w", err)
	}
	createdAt := c.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now()
	}
	nowStr := createdAt.UTC().Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("authz: register tx: %w", err)
	}
	defer tx.Rollback()

	var (
		polTenant   string
		polRoute    string
		polURIsJSON string
		polEnabled  int
		polRevoked  sql.NullString
	)
	err = tx.QueryRow(
		`SELECT tenant_id, route_id, redirect_uris_json, enabled, revoked_at
		 FROM authz_trust_policies WHERE id=?`,
		policyID,
	).Scan(&polTenant, &polRoute, &polURIsJSON, &polEnabled, &polRevoked)
	if err == sql.ErrNoRows {
		return ErrTrustPolicyInactive
	}
	if err != nil {
		return fmt.Errorf("authz: verify trust policy: %w", err)
	}
	if polTenant != tenant || polRoute != route || polEnabled != 1 || polRevoked.Valid {
		return ErrTrustPolicyInactive
	}
	var polURIs []string
	if uerr := json.Unmarshal([]byte(polURIsJSON), &polURIs); uerr != nil || !ExactRedirectURISetEqual(polURIs, c.RedirectURIs) {
		return ErrTrustPolicyInactive
	}
	var n int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM authz_clients WHERE tenant_id=? AND route_id=?`,
		c.Tenant, c.Route).Scan(&n); err != nil {
		return fmt.Errorf("authz: count clients: %w", err)
	}
	if n >= MaxClientsPerRoute {
		var victimID string
		err := tx.QueryRow(
			`SELECT c.id FROM authz_clients c
			 WHERE c.tenant_id=? AND c.route_id=? AND c.revoked_at IS NULL
			   AND NOT EXISTS (
			     SELECT 1 FROM authz_grants g
			     WHERE g.client_id=c.id AND g.tenant_id=c.tenant_id AND g.route_id=c.route_id
			       AND g.status IN ('active', 'revoked')
			   )
			 ORDER BY c.created_at ASC, c.id ASC LIMIT 1`,
			c.Tenant, c.Route).Scan(&victimID)
		if err == sql.ErrNoRows {
			return ErrClientQuota
		}
		if err != nil {
			return fmt.Errorf("authz: select oldest unused client: %w", err)
		}
		if _, err := tx.Exec(
			`DELETE FROM authz_grants WHERE client_id=? AND tenant_id=? AND route_id=? AND status='pending'`,
			victimID, c.Tenant, c.Route); err != nil {
			return fmt.Errorf("authz: delete pending grant for evicted client: %w", err)
		}
		res, err := tx.Exec(
			`DELETE FROM authz_clients
			 WHERE id=? AND tenant_id=? AND route_id=? AND revoked_at IS NULL
			   AND NOT EXISTS (
			     SELECT 1 FROM authz_grants g
			     WHERE g.client_id=authz_clients.id
			       AND g.tenant_id=authz_clients.tenant_id
			       AND g.route_id=authz_clients.route_id
			       AND g.status IN ('active', 'revoked')
			   )`,
			victimID, c.Tenant, c.Route)
		if err != nil {
			return fmt.Errorf("authz: evict oldest unused client: %w", err)
		}
		deleted, _ := res.RowsAffected()
		if deleted != 1 {
			return ErrClientQuota
		}
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_clients(id, name, redirect_uris, created_at, tenant_id, route_id, client_secret_hash, client_mode, refresh_policy) VALUES(?,?,?,?,?,?,?,?,?)`,
		c.ID, c.Name, string(uris), nowStr, c.Tenant, c.Route, c.ClientSecretHash, defaultClientMode(c.ClientMode), c.RefreshPolicy); err != nil {
		return fmt.Errorf("authz: register client: %w", err)
	}
	if _, err := tx.Exec(
		`INSERT INTO authz_grants(client_id, tenant_id, route_id, status, skip_pairing, auth_method, trust_policy_id, created_at, updated_at) VALUES(?,?,?,?,1,?,?,?,?)`,
		c.ID, tenant, route, string(GrantActive), GrantMethodTrustPolicy, policyID, nowStr, nowStr); err != nil {
		return fmt.Errorf("authz: seed direct grant: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("authz: register commit: %w", err)
	}
	return nil
}

// PruneAbandonedClients reclaims registrations that are older than
// MaxPendingClientAge and have NO grant row on their route. The predicate
// preserves every identity with authorization state: a revoked client
// (its id reservation is security-relevant), and any client a grant row
// attaches to — active or revoked. Deleting those would forge a new
// identity over retained authority.
func (s *SQLStore) PruneAbandonedClients(now time.Time) (int, error) {
	cutoff := now.Add(-MaxPendingClientAge).UTC().Format(time.RFC3339Nano)
	if _, err := s.db.Exec(
		`DELETE FROM authz_grants
		 WHERE status='pending'
		   AND client_id IN (
		     SELECT id FROM authz_clients WHERE created_at < ? AND revoked_at IS NULL
		   )`,
		cutoff); err != nil {
		return 0, fmt.Errorf("authz: prune pending grants: %w", err)
	}
	res, err := s.db.Exec(
		`DELETE FROM authz_clients
		 WHERE created_at < ? AND revoked_at IS NULL
		   AND NOT EXISTS (SELECT 1 FROM authz_grants g
		                    WHERE g.client_id=authz_clients.id
		                      AND g.tenant_id=authz_clients.tenant_id
		                      AND g.route_id=authz_clients.route_id
		                      AND g.status IN ('active', 'revoked'))`,
		cutoff)
	if err != nil {
		return 0, fmt.Errorf("authz: prune abandoned clients: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// RevokeClient marks a client revoked. The row is retained so the id cannot
// be re-registered to bypass the revocation.
func (s *SQLStore) RevokeClient(id string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.Exec(`UPDATE authz_clients SET revoked_at=? WHERE id=? AND revoked_at IS NULL`, now, id)
	if err != nil {
		return fmt.Errorf("authz: revoke client: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("authz: unknown client %q", id)
	}
	_ = s.RevokeOpaqueRefreshForClient(id)
	return nil
}
