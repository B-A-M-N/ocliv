package authz

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"
)

// Policy bounds for the managed authorization plane. They live beside the
// store because both the durable store (pruning) and the HTTP handlers
// (quotas) enforce them.
const (
	// DefaultPairingTTL bounds one pairing credential: it is single-use,
	// and an unused one dies within this window.
	DefaultPairingTTL = time.Hour
	// DefaultRevocationRetention bounds how long token revocations are
	// retained. It far exceeds any token lifetime, so pruning can never
	// resurrect access.
	DefaultRevocationRetention = 30 * 24 * time.Hour
	// MaxClientsPerRoute bounds public dynamic registration per route.
	MaxClientsPerRoute = 200
	// MaxPendingConsentsPerRoute bounds outstanding (unconsumed,
	// unexpired) consent challenges per route.
	MaxPendingConsentsPerRoute = 100
	// MaxPendingClientAge bounds the normal retention of a registration
	// that has never received operator approval. Public DCR is
	// unauthenticated, so abandoned entries are pruned after this window.
	// At quota, the oldest unrevoked no-grant entry may be evicted earlier;
	// every identity with a grant row and every revoked ID reservation is
	// retained.
	MaxPendingClientAge = 7 * 24 * time.Hour
)

// ErrClientQuota reports a route whose client table is full and contains
// no safely evictable unapproved registration.
var ErrClientQuota = fmt.Errorf("authz: route client quota exhausted")

// ErrTrustPolicyInactive reports that a trust policy matched prior to
// registration is no longer active, enabled, unrevoked, or exact-matching
// inside the atomic registration transaction.
var ErrTrustPolicyInactive = fmt.Errorf("authz: trust policy is inactive or revoked")

// Typed authority mutation errors (OCL-R15-006, OCL-R15-007).
var (
	ErrPublicationNotFound  = fmt.Errorf("authz: unknown or unowned publication")
	ErrAuthorityRevoked     = fmt.Errorf("authz: initiating authority revoked")
	ErrAuthorityConflict    = fmt.Errorf("authz: conflicting authority revision")
	ErrInvalidInput         = fmt.Errorf("authz: invalid policy or scope input")
	ErrNotFound             = fmt.Errorf("authz: resource not found")
	ErrStoreFault           = fmt.Errorf("authz: persistence failure")
	ErrBrowserProofMismatch = fmt.Errorf("authz: browser completion proof mismatch")
)

// PublicationMutationAuthority binds management key ownership and optional
// expected policy revision inside the security-state mutation transaction
// (OCL-R15-006, OCL-R16-007, OCL-R16-008).
//   - ExpectedRev == nil: unconditional mutation (no CAS precondition)
//   - *ExpectedRev == 0:  require absence of an existing policy row
//   - *ExpectedRev > 0:   require exact current revision match
type PublicationMutationAuthority struct {
	TenantID    string
	RouteID     string
	OwnerKeyID  string
	ExpectedRev *uint64
}

// ClientRevocationResult describes the committed authority removals from a
// single transaction-consistent client revocation (OCL-R15-005).
type ClientRevocationResult struct {
	ClientID             string
	TenantID             string
	RouteID              string
	RevokedOpaqueRefresh int
	RevokedGrant         bool
	RevokedClient        bool
	// RevokedAgentCredentials counts agent credential rows stamped revoked
	// by this transaction (agent-mode clients only, OCL-R29-005). Tombstones
	// are preserved: previously revoked rows are not re-stamped.
	RevokedAgentCredentials int
}

// GrantStatus is the operator approval state of a client grant.
type GrantStatus string

const (
	// GrantPending means the client registered but no operator has approved
	// it. A pending grant cannot mint a code or token.
	GrantPending GrantStatus = "pending"
	// GrantActive means an operator approved the client for this route.
	GrantActive GrantStatus = "active"
	// GrantRevoked means the operator revoked the client. Existing tokens
	// fail closed at admission.
	GrantRevoked GrantStatus = "revoked"
)

// Client is a dynamically registered OAuth client (RFC 7591). Registration
// never implies access.
type Client struct {
	ID           string
	Name         string
	RedirectURIs []string
	CreatedAt    time.Time
	RevokedAt    *time.Time
	// Tenant + Route scope the registration to the route it was made
	// through: the relay is a route-scoped Authorization Server, so a
	// client_id minted for one route is not an identity on another.
	Tenant string
	Route  string
	// ClientMode is "public" (default, DCR) or "confidential" (pre-registered
	// with a secret hash, e.g. for Google persistent-linking opaque refresh).
	ClientMode       string
	ClientSecretHash string
	// RefreshPolicy is "" (default rotating) or "google_confidential" (stable
	// opaque refresh token extended in place for Google Connected Apps).
	RefreshPolicy string
}

// OpaqueRefresh represents a persistent opaque refresh token bound to a
// client, tenant, route, and durable refresh-token family (OCL-PAIR-009).
type OpaqueRefresh struct {
	TokenHash         string
	FamilyID          string
	ClientID          string
	Tenant            string
	Route             string
	Scope             string
	ExpiresAt         time.Time
	AbsoluteExpiresAt time.Time
	LastUsedAt        time.Time
	RevokedAt         *time.Time
}

// Grant is an operator approval binding one client to one tenant + route.
//
// A public client_id is not a credential: anyone who learns it can start an
// authorization flow. The approval therefore also issues a pairing secret
// (stored only as a hash) that the client must present to obtain a code.
// The pairing secret is single-use and expires: each authorization
// transaction consumes one credential, and an ACTIVE grant by itself never
// mints a code. Losing the pairing secret is a compromise of that grant
// until it expires or is rotated, exactly as losing a client secret would be.
type Grant struct {
	ClientID  string
	Tenant    string
	Route     string
	Status    GrantStatus
	CreatedAt time.Time
	UpdatedAt time.Time
	// PairingHash is the hex SHA-256 of the pairing secret. Empty means no
	// pairing secret has been issued; consent then always fails closed.
	PairingHash string
	// PairingIssuedAt is when the current pairing secret was minted.
	PairingIssuedAt time.Time
	// PairingExpiresAt bounds the current pairing secret. Zero means no
	// secret was ever issued.
	PairingExpiresAt time.Time
	// PairingConsumedAt is set once the secret has been used; a consumed
	// secret never authorizes a second transaction.
	PairingConsumedAt *time.Time
	// SkipPairing is true when an operator explicitly approved this grant
	// with --direct, allowing /oauth/authorize to issue an authorization code
	// without showing the interactive pairing_secret consent form.
	SkipPairing bool
	// Provenance tracks how this grant was authorized (OCL-006): legacy,
	// pairing, direct_operator, trust_policy, or federated_oidc with bound
	// policy/issuer/subject identifiers.
	Provenance GrantProvenance
	// AllowedScopes is the client-specific scope ceiling approved for this
	// grant (OCL-R13-002). Empty defaults conservatively to
	// DefaultGrantAllowedScopes() (mcp:tools offline_access), NEVER ocliv:write.
	AllowedScopes []string
	// ClientName and RedirectURIs are populated by ListGrants from
	// authz_clients for operator display.
	ClientName   string
	RedirectURIs []string
}

// Consent is a one-time, expiring, transaction-bound authorization challenge.
// It carries the authorization request it was created for, so a stolen
// challenge cannot be replayed against a different transaction. In native
// Ocliv authentication (canonical default), the operator approves or denies
// the specific challenge over the Ed25519-signed management channel without
// copying pairing secrets.
type Consent struct {
	Challenge        string     `json:"challenge"`
	ClientID         string     `json:"client_id"`
	ClientName       string     `json:"client_name,omitempty"`
	Tenant           string     `json:"tenant_id,omitempty"`
	Route            string     `json:"route_id,omitempty"`
	RedirectURI      string     `json:"redirect_uri"`
	CodeChallenge    string     `json:"-"`
	State            string     `json:"-"`
	Resource         string     `json:"resource,omitempty"`
	Scope            string     `json:"scope,omitempty"`
	Decision         string     `json:"decision"` // "pending" | "approved" | "denied"
	DecidedAt        *time.Time `json:"decided_at,omitempty"`
	DecidedByKeyID   string     `json:"decided_by_key_id,omitempty"`
	BrowserProofHash string     `json:"-"`
	ExpiresAt        time.Time  `json:"expires_at"`
	ConsumedAt       *time.Time `json:"consumed_at,omitempty"`
}

// Expired reports whether the challenge has passed its expiry.
func (c *Consent) Expired() bool { return time.Now().After(c.ExpiresAt) }

// AuthzAudit is one authorization-plane decision record.
type AuthzAudit struct {
	Time     time.Time
	Actor    string
	Tenant   string
	Route    string
	ClientID string
	Action   string
	Result   string
	Detail   string
}

// Code is a single-use authorization code with its PKCE binding.
type Code struct {
	Code            string
	ClientID        string
	Tenant          string
	Route           string
	RedirectURI     string
	Challenge       string
	ChallengeMethod string
	Scope           string
	ExpiresAt       time.Time
	ConsumedAt      *time.Time
}

// Expired reports whether the code has passed its expiry.
func (c *Code) Expired() bool { return time.Now().After(c.ExpiresAt) }

// Store is the authorization state. Implementations must be safe for
// concurrent use. The relay's SQL implementation (schemaV8) is added in
// Phase 2; the in-memory implementation here backs unit and security tests.
type Store interface {
	RegisterClient(c Client) error
	GetClient(id string) (*Client, error)
	RevokeClient(id string) error
	// TryRegisterClientWithPendingGrant atomically registers a client and
	// creates its initial GrantPending row in one transaction.
	TryRegisterClientWithPendingGrant(c Client, tenant, route string) error
	// TryRegisterClientWithTrustPolicy atomically verifies that policyID is
	// still active, unrevoked, scoped to (tenant, route), and exact-matching
	// c.RedirectURIs, then registers the client and creates an ACTIVE Grant
	// with SkipPairing=true in one transaction. Returns ErrTrustPolicyInactive
	// if the policy was revoked or modified concurrently.
	TryRegisterClientWithTrustPolicy(c Client, tenant, route, policyID string) error

	// Trust policy management (route-scoped exact-redirect policies).
	CreateTrustPolicy(p ClientTrustPolicy) error
	ListTrustPolicies(tenant, route string) ([]ClientTrustPolicy, error)
	RevokeTrustPolicy(tenant, route, idOrKind string) (int, error)
	MatchTrustPolicy(tenant, route string, redirectURIs []string) (*ClientTrustPolicy, error)

	// Federated visitor authorization policies & single-use OIDC transactions (OCL-005).
	SetVisitorAuthPolicy(p VisitorAuthPolicy) error
	GetVisitorAuthPolicy(tenant, route string) (*VisitorAuthPolicy, error)
	RevokeVisitorAuthPolicy(tenant, route string) (int, error)
	CreateOIDCTransaction(tx OIDCTransaction) error
	ConsumeOIDCTransaction(state, expectedTenant, expectedRoute string) (*OIDCTransaction, error)
	CountPendingOIDCTransactions(tenant, route string) (int, error)

	// ApproveGrantWithProvenance atomically activates a grant with explicit
	// provenance (e.g. federated_oidc + trust_policy_id + issuer + subject).
	// It refuses unknown/wrong-tenant clients and never resurrects a revoked grant.
	ApproveGrantWithProvenance(clientID, tenant, route string, skipPairing bool, prov GrantProvenance) error
	// ApproveFederatedGrantAtomic transactionally validates client identity,
	// publication state, current trust policy, current visitor policy state &
	// revision, allowed issuer/subject, and grant revocation state in ONE
	// atomic transaction before activating a federated grant (OCL-005).
	ApproveFederatedGrantAtomic(req FederatedGrantActivation) error
	CreateOpaqueRefresh(r OpaqueRefresh) error
	GetOpaqueRefresh(tokenHash, clientID, tenant, route string) (*OpaqueRefresh, error)
	RotateOpaqueRefresh(oldHash, newHash, clientID, tenant, route, expectedScope string, now time.Time, extendBy time.Duration) (*OpaqueRefresh, error)
	ExtendOpaqueRefresh(tokenHash, clientID, tenant, route, expectedScope string, now time.Time, extendBy time.Duration) (*OpaqueRefresh, error)
	RevokeOpaqueRefresh(tokenHash, tenant, route string, now time.Time) error
	RevokeOpaqueRefreshForClient(clientID string) error

	CreateGrant(g Grant) error
	GetGrant(clientID, tenant, route string) (*Grant, error)
	// ApproveGrant flips a grant active. It never resurrects a revoked
	// grant: a revocation is terminal until the grant row is deleted.
	ApproveGrant(clientID, tenant, route string) error
	// ApproveGrantWithPairingSecret atomically activates the grant AND
	// issues the pairing secret: an approval that cannot persist its
	// credential must not leave an ACTIVE grant that no consent can ever
	// complete. It refuses a revoked grant.
	ApproveGrantWithPairingSecret(clientID, tenant, route, secret string, ttl time.Duration) error
	// ApproveGrantDirect activates a grant with skip_pairing=true for a
	// client belonging to the same tenant (including cross-route grants).
	// It refuses unknown clients, cross-tenant clients, and revoked grants.
	ApproveGrantDirect(clientID, tenant, route string) error
	RevokeGrant(clientID, tenant, route string) error
	// RevokeGrantsForRoute revokes every grant of one route in a single
	// step and returns how many rows changed. Removing a route must
	// retire its approvals: an approval is authority over a route that
	// no longer exists, and leaving it active would let a later route
	// with the same id inherit it.
	RevokeGrantsForRoute(tenant, route string) (int, error)

	// Durable publication-scoped authorization policy and client-specific
	// grant scope bounds (OCL-R13-001, OCL-R13-002, OCL-R14-002, OCL-R15-005/006).
	GetPublicationPolicy(tenant, route string) (*PublicationAuthorityPolicy, error)
	SetPublicationPolicy(p PublicationAuthorityPolicy) (*PublicationAuthorityPolicy, error)
	SetPublicationPolicyAuthorized(auth PublicationMutationAuthority, p PublicationAuthorityPolicy) (*PublicationAuthorityPolicy, error)
	SetGrantAllowedScopes(clientID, tenant, route string, scopes []string) (*GrantScopeMutationResult, error)
	SetGrantAllowedScopesAuthorized(auth PublicationMutationAuthority, clientID string, scopes []string) (*GrantScopeMutationResult, error)
	RevokeClientAuthority(auth PublicationMutationAuthority, clientID string) (*ClientRevocationResult, error)
	RevokeTrustPolicyAuthorized(auth PublicationMutationAuthority, idOrKind string) (int, error)
	SetVisitorAuthPolicyAuthorized(auth PublicationMutationAuthority, p VisitorAuthPolicy) error
	RevokeVisitorAuthPolicyAuthorized(auth PublicationMutationAuthority) (int, error)

	// SetPairingSecret issues (or rotates) the pairing secret for a grant,
	// storing only its hash. The plaintext is returned once to the
	// operator. ttl bounds the credential; the store stamps its expiry.
	SetPairingSecret(clientID, tenant, route, secret string, ttl time.Duration) error
	// ConsumePairingSecret atomically validates and burns a pairing secret:
	// a secret authorizes exactly one consent transaction and is then
	// dead. Expired or already-consumed secrets fail closed, and the
	// check-and-burn happen in one step so a replay cannot race it.
	ConsumePairingSecret(clientID, tenant, route, secret string) (bool, error)

	// CreateConsent stores a one-time consent challenge.
	CreateConsent(c Consent) error
	// ConsumeConsent atomically marks a challenge consumed and returns it.
	ConsumeConsent(challenge string) (*Consent, error)
	// ListPendingConsents returns unconsumed, unexpired, pending consent
	// transactions for (tenant, route), newest first.
	ListPendingConsents(tenant, route string) ([]Consent, error)
	// GetConsentStatus returns the current state of a consent challenge
	// scoped to (tenant, route) without consuming it.
	GetConsentStatus(challenge, tenant, route string) (*Consent, error)
	// DecideConsentTransaction atomically approves or denies one pending
	// consent transaction on behalf of the authenticated publisher operator
	// (Ed25519 keyID). Approval activates the durable grant (operator_tx) in
	// the same transaction without issuing or copying pairing secrets.
	DecideConsentTransaction(challenge, tenant, route, operatorKeyID string, approve bool) (*Consent, error)
	// DecideConsentTransactionAuthorized verifies live publication ownership
	// inside the same mutation transaction as the consent decision (OCL-PAIR-007).
	DecideConsentTransactionAuthorized(auth PublicationMutationAuthority, challenge, operatorKeyID string, approve bool) (*Consent, error)
	// ConsumeDecidedConsent atomically consumes an approved or denied consent
	// transaction scoped to (tenant, route) so it can complete the OAuth
	// browser redirect at most once.
	ConsumeDecidedConsent(challenge, expectedTenant, expectedRoute string) (*Consent, error)
	// CompleteApprovedConsentWithCode atomically verifies the browser completion
	// proof, client, active grant, publication/visitor policy, consumes the
	// decided consent, and (when approved) persists preparedCode in ONE
	// transaction (OCL-PAIR-005, OCL-PAIR-006).
	CompleteApprovedConsentWithCode(challenge, expectedTenant, expectedRoute, browserProofHash string, preparedCode Code) (*Consent, error)

	// CountClients reports clients registered for a route.
	CountClients(tenant, route string) (int, error)
	// CountPendingConsents reports unconsumed, unexpired consent
	// challenges for a route.
	CountPendingConsents(tenant, route string) (int, error)
	// TryRegisterClient enforces the per-route client bound and inserts
	// atomically. If full, it evicts the oldest unrevoked registration
	// with no grant; granted identities and revoked ID reservations are
	// retained. ErrClientQuota reports a full route with no safe eviction.
	TryRegisterClient(c Client) error
	// PruneAbandonedClients deletes registrations that are older than
	// MaxPendingClientAge and have NO grant row on this route: pending
	// registrations nobody ever completed are reclaimable so the table
	// cannot be permanently exhausted, while approved and revoked
	// identities (and any client a grant row attaches to) are preserved.
	// It returns how many rows were reclaimed.
	PruneAbandonedClients(now time.Time) (int, error)
	// PruneAuthzExpired deletes lifecycle-expired authorization rows:
	// consumed or expired codes, consumed or expired challenges, and
	// revocations past their retention window. Pruning can never
	// resurrect access: authority lives in grants and clients.
	PruneAuthzExpired(now time.Time) error

	// RevokeToken durably revokes one token by its jti.
	RevokeToken(jti, clientID, tenant, route string) error
	// BurnToken atomically revokes one token by its jti and reports
	// whether THIS call performed the burn. It is the single-use
	// primitive for refresh rotation: exactly one concurrent caller can
	// burn a given refresh token, and every other caller is told it
	// lost. A separate method from RevokeToken because RFC 7009
	// revocation is idempotent (a repeat revoke is a success), while a
	// rotation burn must be observable to the loser.
	BurnToken(jti, clientID, tenant, route string) (bool, error)
	// BurnRefreshTokenAuthorized atomically revalidates live client/grant/policy
	// and scope authority AND burns the presented public refresh token jti
	// inside ONE transaction (OCL-R9-011, OCL-R14-001).
	BurnRefreshTokenAuthorized(jti, clientID, tenant, route, requestedScope string) (bool, error)
	// IsTokenRevoked reports whether a jti is revoked for this tenant+route.
	// Revocation is scoped so one route's revocation cannot affect another.
	IsTokenRevoked(jti, tenant, route string) (bool, error)

	// AuditAuthz records an authorization-plane decision.
	AuditAuthz(actor, tenant, route, clientID, action, result, detail string) error
	// ListAuthzAudit returns the most recent audit records.
	ListAuthzAudit(limit int) ([]AuthzAudit, error)

	// RecordHostObservation records a privacy-safe external host OAuth/MCP
	// lifecycle observation (OCL-009).
	RecordHostObservation(obs HostObservation) error
	// ListHostObservations returns recent host observations for a route, newest first.
	ListHostObservations(tenant, route string, limit int) ([]HostObservation, error)

	CreateCode(c Code) error
	// PeekCode reads and validates an unconsumed, unexpired code bound to
	// (client, tenant, route) without consuming it (OCL-R3-006).
	PeekCode(code, client, tenant, route string) (*Code, error)
	// InvalidateCode marks an authorization code consumed without issuing
	// credentials (used for fail-closed PKCE anti-brute-force invalidation).
	InvalidateCode(code, client, tenant, route string) error
	// ConsumeCode atomically marks a code consumed and returns it, scoped
	// to the expected client + tenant + route. The scope check happens
	// before any consumption write, so a foreign route's redemption
	// attempt can neither mint tokens nor destroy another route's code.
	ConsumeCode(code, client, tenant, route string) (*Code, error)
	// ConsumeCodeWithOpaqueRefresh is the authoritative issuance transaction:
	// it atomically revalidates active client + active grant inside ONE
	// transaction, consumes the authorization code, and inserts any prepared
	// opaque refresh token so any failure rolls back code consumption
	// (OCL-R4-005, OCL-R6-007).
	ConsumeCodeWithOpaqueRefresh(code, client, tenant, route string, refresh *OpaqueRefresh) (*Code, error)

	// Owner-authorized, capability-bound connection enrollments (V27).
	CreateEnrollmentAuthorized(auth PublicationMutationAuthority, e Enrollment) error
	GetEnrollmentByCapHash(capHash, tenant, route string) (*Enrollment, error)
	GetEnrollmentByID(id, tenant, route string) (*Enrollment, error)
	ListEnrollments(tenant, route string) ([]Enrollment, error)
	RegisterEnrollmentCandidate(capHash, tenant, route string, c Client, now time.Time) (*Enrollment, error)
	PrepareEnrollmentAuthCode(capHash, clientID, tenant, route string, code Code, now time.Time) (*Enrollment, error)
	SettleEnrollmentCodeWithOpaqueRefresh(capHash, code, clientID, tenant, route string, refresh *OpaqueRefresh, now time.Time) (*Code, *Enrollment, error)
	HasActiveEnrolledResource(clientID, tenant, route, capHash string) (bool, error)
	RevokeEnrollmentAuthorized(auth PublicationMutationAuthority, enrollmentID string, now time.Time) (*ClientRevocationResult, error)
	// ReauthorizeEnrollmentAuthorized atomically replaces one enrollment with
	// a fresh capability: owner authority, previous enrollment state,
	// replacement scope ceiling, and quota are validated in the same
	// transaction that revokes the previous enrollment and inserts the
	// replacement (OCL-CLOSE-002). A replacement failure leaves the previous
	// enrollment fully valid. The caller invalidates live streams only after
	// this returns success.
	ReauthorizeEnrollmentAuthorized(auth PublicationMutationAuthority, previousID string, replacement Enrollment, now time.Time) (*EnrollmentReplacementResult, error)
	PruneExpiredEnrollmentState(now time.Time) (int, error)

	// Owner-issued agent API credentials (V28, OCL-AGENT-001/003).
	CreateAgentCredentialAuthorized(auth PublicationMutationAuthority, iss AgentCredentialIssuance, now time.Time) (*AgentCredential, error)
	GetAgentCredential(id, tenant, route string) (*AgentCredential, error)
	ListAgentCredentials(tenant, route string) ([]AgentCredential, error)
	// RevokeAgentCredentialAuthorized revokes exactly ONE credential;
	// the agent client identity and grant survive so a rotated successor
	// keeps working (OCL-R28-005).
	RevokeAgentCredentialAuthorized(auth PublicationMutationAuthority, credentialID string, now time.Time) (*AgentCredentialRotationResult, error)
	// RevokeAgentIdentityAuthorized withdraws the entire agent identity:
	// all credentials of the client, the client, its grant, and refresh
	// tokens (OCL-R28-005).
	RevokeAgentIdentityAuthorized(auth PublicationMutationAuthority, clientID string, now time.Time) (*ClientRevocationResult, error)
	// RotateAgentCredentialAuthorized atomically replaces one credential
	// while preserving the stable client identity, label, and issuing
	// authority (OCL-R28-006 — no newClientID parameter).
	RotateAgentCredentialAuthorized(auth PublicationMutationAuthority, previousID string, replacement AgentCredential, now time.Time) (*AgentCredentialRotationResult, error)
	// ValidateAgentCredential runs the full agent admission predicate for a
	// presented raw key against one exact (tenant, route): hash match
	// (constant time), not revoked, not expired, client active, grant active
	// with live scope policy. Any failure denies; no verifier fallback.
	ValidateAgentCredential(rawKey, tenant, route string, now time.Time) (*AgentCredential, error)
	// TouchAgentCredentialLastUsed records bounded last-use telemetry.
	TouchAgentCredentialLastUsed(id string, now time.Time) error
}

// MemStore is an in-memory Store for tests and local evaluation.
type MemStore struct {
	mu                   sync.Mutex
	clients              map[string]*Client
	grants               map[string]*Grant // key: clientID + "\x00" + tenant + "\x00" + route
	codes                map[string]*Code
	revocations          map[string]time.Time // key: jti\x00tenant\x00route -> revokedAt
	consent              map[string]*Consent
	audit                []AuthzAudit
	hostObs              []HostObservation
	opaqueRefresh        map[string]*OpaqueRefresh
	trustPolicies        map[string]*ClientTrustPolicy
	visitorPolicies      map[string]*VisitorAuthPolicy // key: tenant + "\x00" + route
	oidcTx               map[string]*OIDCTransaction
	pubPolicies          map[string]*PublicationAuthorityPolicy // key: tenant + "\x00" + route
	enrollments          map[string]*Enrollment
	enrollmentCandidates map[string]map[string]bool // enrollmentID -> set of candidate clientIDs
	agentCredentials     map[string]*memAgentCredential
	// agentKeys models the publisher key lifecycle (MemStore parity with the
	// SQLStore agent_keys authority checks, OCL-AGENT-003): key ID ->
	// {tenant, active, revokedAt}. Keys absent from this map are treated as
	// valid with MemStore deferring owner validation to the relay layer
	// (mirrors the pre-existing publicationRevokedLocked contract).
	agentKeys map[string]*memAgentKey
	// publicationAuthorities is the explicit publication ownership fixture
	// (OCL-R28-009): key (tenant, route) -> owner/revocation state.
	publicationAuthorities map[string]*memPublicationAuthority
}

// memAgentKey captures the restore-relevant lifecycle of one publisher key
// for MemStore authority checks.
type memAgentKey struct {
	tenant    string
	active    bool
	revokedAt *time.Time
}

// SetAgentKeyStatus records a publisher key's lifecycle state for MemStore
// authority validation. Test and relay setup paths register keys here; keys
// never registered are treated as valid (relay-layer ownership check).
func (m *MemStore) SetAgentKeyStatus(keyID, tenant string, active bool, revokedAt *time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.agentKeys == nil {
		m.agentKeys = map[string]*memAgentKey{}
	}
	m.agentKeys[keyID] = &memAgentKey{tenant: tenant, active: active, revokedAt: revokedAt}
}

// verifyAgentKeyAuthorityLocked enforces the same key-authority predicate as
// the SQLStore: an explicitly registered key must belong to the authority's
// tenant and be active and unrevoked.
func (m *MemStore) verifyAgentKeyAuthorityLocked(auth PublicationMutationAuthority) error {
	if auth.OwnerKeyID == "" {
		return nil
	}
	k, ok := m.agentKeys[auth.OwnerKeyID]
	if !ok {
		// Unregistered keys: relay-layer ownership validation, same contract
		// as publicationRevokedLocked.
		return nil
	}
	if k.tenant != auth.TenantID || !k.active || k.revokedAt != nil {
		return ErrAuthorityRevoked
	}
	return nil
}

// NewMemStore returns an empty in-memory store.
func NewMemStore() *MemStore {
	return &MemStore{
		clients: map[string]*Client{},
		grants:  map[string]*Grant{},
		codes:   map[string]*Code{},
	}
}

// HashSecret returns the hex SHA-256 of a secret. Only hashes are stored.
func HashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// MintJTI returns a fresh token identifier for revocation tracking.
func MintJTI() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("authz: jti: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// MintPairingSecret returns a fresh pairing secret for an approved grant.
func MintPairingSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("authz: pairing secret: %w", err)
	}
	return "pair_" + base64.RawURLEncoding.EncodeToString(buf), nil
}

// AuditAuthz records an authorization-plane decision.
func (m *MemStore) AuditAuthz(actor, tenant, route, clientID, action, result, detail string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audit = append(m.audit, AuthzAudit{
		Time: time.Now(), Actor: actor, Tenant: tenant, Route: route,
		ClientID: clientID, Action: action, Result: result, Detail: RedactEnrollmentCap(detail),
	})
	return nil
}

// ListAuthzAudit returns the most recent audit records, newest first.
func (m *MemStore) ListAuthzAudit(limit int) ([]AuthzAudit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]AuthzAudit, 0, len(m.audit))
	for _, a := range m.audit {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// RecordHostObservation stores a non-secret host observation in memory.
func (m *MemStore) RecordHostObservation(obs HostObservation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if obs.ObservedAt.IsZero() {
		obs.ObservedAt = time.Now().UTC()
	}
	if obs.TransportStatus == "" {
		obs.TransportStatus = "ok"
	}
	if obs.ResultCategory == "" {
		obs.ResultCategory = "ok"
	}
	m.hostObs = append(m.hostObs, obs)
	// Enforce bounded per-route retention (OCL-009).
	count := 0
	for _, o := range m.hostObs {
		if o.TenantID == obs.TenantID && o.RouteID == obs.RouteID {
			count++
		}
	}
	if count > MaxHostObservationsPerRoute {
		excess := count - MaxHostObservationsPerRoute
		kept := make([]HostObservation, 0, len(m.hostObs)-excess)
		for _, o := range m.hostObs {
			if excess > 0 && o.TenantID == obs.TenantID && o.RouteID == obs.RouteID {
				excess--
				continue
			}
			kept = append(kept, o)
		}
		m.hostObs = kept
	}
	return nil
}

// ListHostObservations returns recent observations for (tenant, route), newest first.
func (m *MemStore) ListHostObservations(tenant, route string, limit int) ([]HostObservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 {
		limit = 50
	}
	out := make([]HostObservation, 0)
	for i := len(m.hostObs) - 1; i >= 0; i-- {
		o := m.hostObs[i]
		if o.TenantID == tenant && o.RouteID == route {
			out = append(out, o)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

// ErrRefreshReplay reports that an already-rotated or revoked opaque refresh
// token was replayed and the client's refresh lineage was durably revoked.
var ErrRefreshReplay = fmt.Errorf("authz: opaque refresh replay detected")

// ErrInvalidGrant reports a client-side invalid/expired/revoked grant or
// credential condition (mapped to HTTP 400 invalid_grant rather than 500).
var ErrInvalidGrant = fmt.Errorf("authz: invalid grant")

// ErrUnsupportedCredentialMode reports that a client's mode cannot
// participate in the requested flow (OCL-R28-010): agent-mode identities are
// never eligible for interactive OAuth authorization, code exchange, or
// refresh.
var ErrUnsupportedCredentialMode = fmt.Errorf("authz: unsupported client credential mode")

// MintCode returns a fresh 32-byte URL-safe authorization code.
func MintCode() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("authz: code: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// MintClientID returns a fresh 16-byte URL-safe client id.
func MintClientID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("authz: client id: %w", err)
	}
	return "cli_" + base64.RawURLEncoding.EncodeToString(buf), nil
}

// SortedGrants returns a deterministic list of grants (for the operator UX).
func (m *MemStore) SortedGrants() []Grant {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Grant, 0, len(m.grants))
	for _, g := range m.grants {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Route != out[j].Route {
			return out[i].Route < out[j].Route
		}
		return out[i].ClientID < out[j].ClientID
	})
	return out
}
