package authz

import (
	"bytes"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// SQLStore is the durable Store backed by the relay database (schemaV8).
// It is safe for concurrent use; SQLite serializes writers.
type SQLStore struct {
	db        *sql.DB
	secretKey []byte // optional 32-byte AES-256-GCM key for sealing authz_visitor_policies.client_secret
}

// NewSQLStore wraps a database handle. The schemaV8 tables must exist.
func NewSQLStore(db *sql.DB) *SQLStore { return &SQLStore{db: db} }

// SetSecretKey configures the 32-byte key used to encrypt and decrypt
// authz_visitor_policies.client_secret at rest in SQLite.
func (s *SQLStore) SetSecretKey(key []byte) {
	if len(key) == 0 {
		s.secretKey = nil
		return
	}
	cp := make([]byte, len(key))
	copy(cp, key)
	s.secretKey = cp
}

// AuditAuthz records an authorization-plane decision.
func (s *SQLStore) AuditAuthz(actor, tenant, route, clientID, action, result, detail string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.db.Exec(
		`INSERT INTO authz_audit(time, actor, tenant_id, route_id, client_id, action, result, detail)
		 VALUES(?,?,?,?,?,?,?,?)`,
		now, actor, tenant, route, clientID, action, result, RedactEnrollmentCap(detail)); err != nil {
		return fmt.Errorf("authz: audit: %w", err)
	}
	return nil
}

// ListAuthzAudit returns the most recent audit records, newest first.
func (s *SQLStore) ListAuthzAudit(limit int) ([]AuthzAudit, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(
		`SELECT time, actor, tenant_id, route_id, client_id, action, result, detail
		 FROM authz_audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("authz: list audit: %w", err)
	}
	defer rows.Close()
	var out []AuthzAudit
	for rows.Next() {
		var a AuthzAudit
		var ts string
		if err := rows.Scan(&ts, &a.Actor, &a.Tenant, &a.Route, &a.ClientID,
			&a.Action, &a.Result, &a.Detail); err != nil {
			return nil, fmt.Errorf("authz: scan audit: %w", err)
		}
		a.Time, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, a)
	}
	return out, rows.Err()
}

// RecordHostObservation persists a privacy-safe host observation (OCL-009)
// and enforces per-route bounded retention (MaxHostObservationsPerRoute).
func (s *SQLStore) RecordHostObservation(obs HostObservation) error {
	if obs.TenantID == "" || obs.RouteID == "" || obs.Stage == "" {
		return nil
	}
	if obs.ObservedAt.IsZero() {
		obs.ObservedAt = time.Now().UTC()
	}
	admittedAt := ""
	if !obs.AdmittedAt.IsZero() {
		admittedAt = obs.AdmittedAt.UTC().Format(time.RFC3339Nano)
	}
	if obs.ResultCategory == "" {
		obs.ResultCategory = "ok"
	}
	if obs.ClientKind == "" {
		obs.ClientKind = "generic"
	}
	transportOK := 1
	if obs.TransportStatus == "error" {
		transportOK = 0
	}
	synth := 0
	if obs.IsSynthetic {
		synth = 1
	}
	classified, correlated, committed, validated, appSucceeded := 0, 0, 0, 0, 0
	if obs.RequestClassified {
		classified = 1
	}
	if obs.ResponseCorrelated {
		correlated = 1
	}
	if obs.ResponseCommitted {
		committed = 1
	}
	if obs.ProtocolValidated {
		validated = 1
	}
	if obs.ApplicationSucceeded {
		appSucceeded = 1
	}
	if _, err := s.db.Exec(
		`INSERT INTO mcp_host_observations(
		   tenant_id, route_id, canonical_url, client_id, client_kind,
		   protocol_version, publication_generation, stage, transport_ok, result_category,
		   is_synthetic, observed_at, mcp_op_kind, publisher_generation, exchange_id,
		   request_id_fingerprint, request_classified, response_correlated, response_committed,
		   protocol_validated, application_succeeded, terminal_outcome, credential_kind, admitted_at, publisher_lease_id)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		obs.TenantID, obs.RouteID, obs.CanonicalURL, obs.ClientID, obs.ClientKind,
		obs.ProtocolVersion, obs.PublicationGeneration, obs.Stage, transportOK, obs.ResultCategory,
		synth, obs.ObservedAt.UTC().Format(time.RFC3339Nano), obs.MCPOpKind,
		obs.PublisherGeneration, obs.ExchangeID, obs.RequestFingerprint, classified, correlated,
		committed, validated, appSucceeded, obs.TerminalOutcome, obs.CredentialKind, admittedAt, obs.PublisherLeaseID,
	); err != nil {
		return fmt.Errorf("authz: record host observation: %w", err)
	}
	// Bound per-route observation history so long-running relays cannot grow unbounded.
	_, _ = s.db.Exec(
		`DELETE FROM mcp_host_observations
		 WHERE tenant_id=? AND route_id=?
		   AND id NOT IN (
		     SELECT id FROM mcp_host_observations
		     WHERE tenant_id=? AND route_id=?
		     ORDER BY id DESC LIMIT ?
		   )`,
		obs.TenantID, obs.RouteID, obs.TenantID, obs.RouteID, MaxHostObservationsPerRoute,
	)
	return nil
}

// ListHostObservations returns recent host observations for (tenant, route), newest first.
func (s *SQLStore) ListHostObservations(tenant, route string, limit int) ([]HostObservation, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(
		`SELECT tenant_id, route_id, canonical_url, client_id, client_kind,
		        protocol_version, publication_generation, stage, transport_ok, result_category,
		         is_synthetic, observed_at, COALESCE(mcp_op_kind, ''),
		         COALESCE(publisher_generation, 0), COALESCE(exchange_id, ''),
		         COALESCE(request_id_fingerprint, ''), COALESCE(request_classified, 0),
		         COALESCE(response_correlated, 0), COALESCE(response_committed, 0),
		         COALESCE(protocol_validated, 0), COALESCE(application_succeeded, 0),
		         COALESCE(terminal_outcome, ''), COALESCE(credential_kind, ''), COALESCE(admitted_at, ''),
		         COALESCE(publisher_lease_id, '')
		 FROM mcp_host_observations
		 WHERE tenant_id=? AND route_id=?
		 ORDER BY id DESC LIMIT ?`,
		tenant, route, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("authz: list host observations: %w", err)
	}
	defer rows.Close()
	out := make([]HostObservation, 0)
	for rows.Next() {
		var o HostObservation
		var transportOK int
		var synth int
		var classified, correlated, committed, validated, appSucceeded int
		var admittedAt string
		var ts string
		if err := rows.Scan(&o.TenantID, &o.RouteID, &o.CanonicalURL, &o.ClientID, &o.ClientKind,
			&o.ProtocolVersion, &o.PublicationGeneration, &o.Stage, &transportOK, &o.ResultCategory, &synth, &ts, &o.MCPOpKind,
			&o.PublisherGeneration, &o.ExchangeID, &o.RequestFingerprint, &classified, &correlated,
			&committed, &validated, &appSucceeded, &o.TerminalOutcome, &o.CredentialKind, &admittedAt, &o.PublisherLeaseID); err != nil {
			return nil, fmt.Errorf("authz: scan host observation: %w", err)
		}
		o.RequestClassified = classified != 0
		o.ResponseCorrelated = correlated != 0
		o.ResponseCommitted = committed != 0
		o.ProtocolValidated = validated != 0
		o.ApplicationSucceeded = appSucceeded != 0
		o.AdmittedAt, _ = time.Parse(time.RFC3339Nano, admittedAt)
		if transportOK != 0 {
			o.TransportStatus = "ok"
		} else {
			o.TransportStatus = "error"
		}
		o.IsSynthetic = synth != 0
		o.ObservedAt, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, o)
	}
	return out, rows.Err()
}
func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// LoadIssuer loads the relay's issuer key, creating it on first use.
func (s *SQLStore) LoadIssuer() (*Issuer, error) {
	var (
		kid  string
		priv []byte
	)
	err := s.db.QueryRow(`SELECT kid, priv FROM authz_issuer_key WHERE id=1`).Scan(&kid, &priv)
	if err == sql.ErrNoRows {
		issuer, err := NewIssuer()
		if err != nil {
			return nil, err
		}
		if _, err := s.db.Exec(
			`INSERT INTO authz_issuer_key(id, kid, priv, created_at) VALUES(1,?,?,?)`,
			issuer.KID(), issuer.PrivateKeyBytes(), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return nil, fmt.Errorf("authz: store issuer key: %w", err)
		}
		return issuer, nil
	}
	if err != nil {
		return nil, fmt.Errorf("authz: load issuer key: %w", err)
	}
	return IssuerFromKey(kid, priv)
}

// RotateIssuer generates a new issuer key, replacing the old one. Tokens
// signed by the retired key fail closed at admission. It works whether or
// not an issuer row already exists (INSERT ... ON CONFLICT covers the empty
// table, e.g. after --reset-authority or on a fresh database), verifies that
// exactly one row was persisted, and returns the key actually stored.
func (s *SQLStore) RotateIssuer() (*Issuer, error) {
	issuer, err := NewIssuer()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("authz: rotate issuer key: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(
		`INSERT INTO authz_issuer_key(id, kid, priv, created_at) VALUES(1,?,?,?)
		 ON CONFLICT(id) DO UPDATE SET kid=excluded.kid, priv=excluded.priv, created_at=excluded.created_at`,
		issuer.KID(), issuer.PrivateKeyBytes(), now); err != nil {
		return nil, fmt.Errorf("authz: rotate issuer key: %w", err)
	}
	// Confirm persistence: exactly one row, and it is the key we generated.
	var kid string
	var priv []byte
	if err := tx.QueryRow(`SELECT kid, priv FROM authz_issuer_key WHERE id=1`).Scan(&kid, &priv); err != nil {
		return nil, fmt.Errorf("authz: rotate issuer key: persistence not verifiable: %w", err)
	}
	if kid != issuer.KID() || !bytes.Equal(priv, issuer.PrivateKeyBytes()) {
		return nil, fmt.Errorf("authz: rotate issuer key: persisted key does not match generated key")
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("authz: rotate issuer key: %w", err)
	}
	return issuer, nil
}
