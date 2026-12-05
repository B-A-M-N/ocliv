package authz

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Agent API credential bounds and provenance (OCL-AGENT-001). An agent
// credential is an authentication mechanism bound to an existing-style
// durable client identity and publication grant; it is never an independent
// source of authorization and never carries publisher management authority.
const (
	// DefaultAgentCredentialTTL is the proposed product default lifetime.
	DefaultAgentCredentialTTL = 30 * 24 * time.Hour
	// MaxAgentCredentialTTL bounds every issued credential; an operator may
	// choose any shorter bounded lifetime explicitly.
	MaxAgentCredentialTTL = 365 * 24 * time.Hour
	// AgentKeyPrefix prefixes every agent API key so admission dispatch is
	// unambiguous (recognized prefix -> agent verifier; everything else ->
	// existing OAuth bearer verification).
	AgentKeyPrefix = "ocliv_ak_"

	// ClientModeAgent marks an agent machine identity. It must never fall
	// through to public or confidential OAuth client behavior, and ordinary
	// Dynamic Client Registration must never create one.
	ClientModeAgent = "agent"
	// GrantMethodAgentCredential records how a grant was authorized.
	GrantMethodAgentCredential = "agent_credential"
)

// AgentAccessScope is the ONLY scope an agent credential may exercise
// (OCL-R28-003). Agent admission validates this scope against the live
// grant and publication policy via ValidateScopeAuthority; an agent's
// arbitrary stored grant scope list is never its effective authority, and
// generic grant-scope mutations must never grant management scopes to an
// agent identity.
const AgentAccessScope = "mcp:tools"

// Typed agent credential lifecycle errors.
var (
	ErrAgentCredentialNotFound = errors.New("authz: agent credential not found")
	ErrAgentCredentialRevoked  = errors.New("authz: agent credential revoked")
	ErrAgentCredentialExpired  = errors.New("authz: agent credential expired")
	ErrAgentCredentialQuota    = errors.New("authz: agent credential quota exhausted")
)

// AgentCredential is an owner-issued, route-scoped API credential for one
// autonomous agent. Only SecretHash (hex SHA-256) is ever persisted; the raw
// key is returned exclusively during issuance or rotation.
type AgentCredential struct {
	ID         string     `json:"id"`
	ClientID   string     `json:"client_id"`
	TenantID   string     `json:"tenant_id"`
	RouteID    string     `json:"route_id"`
	OwnerKeyID string     `json:"owner_key_id"`
	Label      string     `json:"label,omitempty"`
	SecretHash string     `json:"-"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// MinAgentCredentialTTL is the shortest lifetime any surface may request for
// an agent credential (OCL-AGENT-008, shared by CLI, relay, and Control
// Center).
const MinAgentCredentialTTL = time.Minute

// ValidateAgentCredentialTTLSeconds validates an explicit TTL in seconds:
// nil means default (DefaultAgentCredentialTTL). The integer is bounded
// BEFORE any time.Duration multiplication (OCL-R29-004), so an overflowed
// value can never wrap into a small or negative duration and pass the
// minimum check. Values < 60s or > MaxAgentCredentialTTL are rejected.
func ValidateAgentCredentialTTLSeconds(ttlSeconds *int64) (time.Duration, error) {
	if ttlSeconds == nil {
		return DefaultAgentCredentialTTL, nil
	}
	min := int64(MinAgentCredentialTTL / time.Second)
	max := int64(MaxAgentCredentialTTL / time.Second)
	if *ttlSeconds < min || *ttlSeconds > max {
		return 0, fmt.Errorf("%w: agent credential lifetime must be between %d seconds and %d seconds",
			ErrInvalidInput, min, max)
	}
	return time.Duration(*ttlSeconds) * time.Second, nil
}

// ValidateAgentCredentialExpiresInDays validates an explicit lifetime in
// whole days BEFORE converting to seconds (OCL-R29-004): days must be in
// [1, 365] so the seconds multiplication can neither overflow nor fall
// below the minimum lifetime.
func ValidateAgentCredentialExpiresInDays(days *int64) (time.Duration, error) {
	if days == nil {
		return DefaultAgentCredentialTTL, nil
	}
	if *days < 1 || *days > 365 {
		return 0, fmt.Errorf("%w: expires_in_days must be between 1 and 365",
			ErrInvalidInput)
	}
	sec := *days * 24 * 3600
	return ValidateAgentCredentialTTLSeconds(&sec)
}

// ErrCorruptAgentCredential marks a persisted agent credential whose
// authorization-critical timestamps cannot be decoded (OCL-R28-007). It is
// fail-closed: admission, rotation, and restore preflight must reject such
// records rather than interpreting them as unlimited authority.
var ErrCorruptAgentCredential = errors.New("authz: corrupt agent credential record")

// Revoked reports whether the credential has been withdrawn.
func (c *AgentCredential) Revoked() bool { return c.RevokedAt != nil }

// Expired reports whether the credential is past its exclusive expiry
// boundary (OCL-R28-007): a zero expiry is a decode failure upstream and is
// treated as expired (never unlimited).
func (c *AgentCredential) Expired(now time.Time) bool {
	return c.ExpiresAt.IsZero() || !now.UTC().Before(c.ExpiresAt)
}

// Active reports whether the credential is neither revoked nor expired.
func (c *AgentCredential) Active(now time.Time) bool {
	return !c.Revoked() && !c.Expired(now)
}

// MintAgentCredential mints a new agent credential ID and raw API key of the
// form ocliv_ak_<credential-id>.<secret>. The secret is 32 bytes from
// crypto/rand, URL-safe base64 encoded; only its SHA-256 digest is persisted.
// With 256 bits of randomness an expensive password hash is unnecessary; the
// constant-time comparison happens in VerifyAgentKey.
func MintAgentCredential() (id, rawKey, secretHash string, err error) {
	idBuf := make([]byte, 12)
	if _, err := rand.Read(idBuf); err != nil {
		return "", "", "", fmt.Errorf("authz: agent credential id: %w", err)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", "", "", fmt.Errorf("authz: agent credential secret: %w", err)
	}
	id = "ak_" + base64.RawURLEncoding.EncodeToString(idBuf)
	rawKey = AgentKeyPrefix + id + "." + base64.RawURLEncoding.EncodeToString(secret)
	secretHash = HashSecret(rawKey)
	return id, rawKey, secretHash, nil
}

// IsAgentKeyFormat reports whether a presented bearer credential has the
// agent API key shape. The dispatch is unambiguous: keys with this prefix go
// to the agent credential verifier and never fall back to OAuth token
// verification (OCL-AGENT-004).
func IsAgentKeyFormat(bearer string) bool {
	return strings.HasPrefix(bearer, AgentKeyPrefix)
}

// AgentKeyCredentialID extracts the credential ID embedded in a raw agent
// key ("ocliv_ak_<id>.<secret>"). Returns "" when the key is malformed.
func AgentKeyCredentialID(bearer string) string {
	rest := strings.TrimPrefix(bearer, AgentKeyPrefix)
	if rest == bearer {
		return ""
	}
	id, _, ok := strings.Cut(rest, ".")
	if !ok || id == "" {
		return ""
	}
	return id
}

// VerifyAgentKeyDigest checks a presented raw key against a persisted digest
// in constant time. Both are hex SHA-256 strings of equal length.
func VerifyAgentKeyDigest(presentedHash, storedHash string) bool {
	return hmac.Equal([]byte(presentedHash), []byte(storedHash))
}

// NormalizeAgentCredentialScopes applies the shared scope ceiling to a
// credential request. Empty selects the conservative default; ocliv:write is
// never grantable through an agent credential because possession of the key
// must never confer publisher management authority.
func NormalizeAgentCredentialScopes(scopes []string) ([]string, error) {
	canonical := NormalizeScopeList(scopes)
	if len(canonical) == 0 {
		canonical = []string{"mcp:tools"}
	}
	for _, sc := range canonical {
		if sc == "ocliv:write" || sc == "ocliv:read" {
			return nil, fmt.Errorf("%w: agent credentials cannot hold management scope %q", ErrInvalidInput, sc)
		}
	}
	return canonical, nil
}

// AgentCredentialSecretHash returns the hex SHA-256 of a raw agent key.
// Re-exported for relay-side admission so both sides hash identically.
func AgentCredentialSecretHash(rawKey string) string {
	sum := sha256.Sum256([]byte(rawKey))
	return hex.EncodeToString(sum[:])
}

// AgentCredentialStatus is the authoritative durable authorization status of
// one agent credential (OCL-R29-008). It is derived from the SAME canonical
// predicates admission uses (ValidateVerifiedPrincipalLive's agent branch),
// never from a parallel approximation. Publisher availability is a separate
// signal and never appears here.
type AgentCredentialStatus string

const (
	AgentStatusActive          AgentCredentialStatus = "active"
	AgentStatusExpired         AgentCredentialStatus = "expired"
	AgentStatusRevoked         AgentCredentialStatus = "revoked"
	AgentStatusIdentityRevoked AgentCredentialStatus = "identity_revoked"
	AgentStatusPolicyDenied    AgentCredentialStatus = "policy_denied"
	// AgentStatusUnknown covers every evaluation fault (storage failure,
	// corrupt record, missing authority rows): a fault must never surface
	// as active.
	AgentStatusUnknown AgentCredentialStatus = "unknown"
)

// EvaluateAgentCredentialStatus projects the durable authorization state of
// one agent credential WITHOUT requiring the raw API key. It mirrors the
// agent branch of ValidateVerifiedPrincipalLive exactly — credential
// lifecycle, client mode/binding/revocation, grant status/provenance,
// visitor and trust policies, and the live publication scope ceiling —
// and maps each denial class to its typed status. Any retrieval fault
// yields AgentStatusUnknown.
func EvaluateAgentCredentialStatus(st Store, cred *AgentCredential, tenant, routeID string, now time.Time) AgentCredentialStatus {
	if st == nil || cred == nil {
		return AgentStatusUnknown
	}
	if cred.Revoked() {
		return AgentStatusRevoked
	}
	if cred.Expired(now) {
		return AgentStatusExpired
	}
	client, err := st.GetClient(cred.ClientID)
	if err != nil || client == nil {
		return AgentStatusUnknown
	}
	if client.RevokedAt != nil {
		return AgentStatusIdentityRevoked
	}
	if client.ClientMode != ClientModeAgent {
		return AgentStatusUnknown
	}
	if client.Tenant != tenant || client.Route != routeID {
		return AgentStatusUnknown
	}
	grant, err := st.GetGrant(cred.ClientID, tenant, routeID)
	if err != nil || grant == nil {
		return AgentStatusUnknown
	}
	if grant.Status != GrantActive {
		return AgentStatusPolicyDenied
	}
	if grant.Provenance.Method != GrantMethodAgentCredential {
		return AgentStatusUnknown
	}
	if err := validateGrantPolicyLive(st, grant, tenant, routeID); err != nil {
		return AgentStatusPolicyDenied
	}
	pubPol, err := st.GetPublicationPolicy(tenant, routeID)
	if err != nil {
		// A publication policy retrieval fault is a storage fault, not a
		// denial (OCL-R29-008): never report active on an error.
		return AgentStatusUnknown
	}
	if err := ValidateScopeAuthority(AgentAccessScope, grant, pubPol); err != nil {
		return AgentStatusPolicyDenied
	}
	return AgentStatusActive
}
