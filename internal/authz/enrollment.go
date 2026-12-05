package authz

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Owner-authorized, capability-bound connection enrollment bounds and states.
const (
	DefaultEnrollmentTTL = 15 * time.Minute
	MaxEnrollmentTTL     = 24 * time.Hour

	// MaxProvisionalClientsPerEnrollment bounds provisional DCR retries before
	// final code-exchange settlement (OCL-ENR-002, OCL-ENR-008).
	MaxProvisionalClientsPerEnrollment = 8
	// MaxOpenEnrollmentsPerRoute bounds outstanding unredeemed invitations per route.
	MaxOpenEnrollmentsPerRoute = 32

	GrantMethodCapabilityEnrollment = "capability_enrollment"

	// MinEnrollmentTTL bounds every enrollment creation and reauthorization
	// surface (CLI, Control Center, relay management API, automatic initial
	// publication issuance) to one shared policy: no surface may invent its
	// own bounds (OCL-CLOSE-004).
	MinEnrollmentTTL = 60 * time.Second

	EnrollmentStateOpen     = "open"
	EnrollmentStateClaimed  = "claimed"
	EnrollmentStateRedeemed = "redeemed"
	EnrollmentStateRevoked  = "revoked"
)

// Typed enrollment lifecycle errors.
var (
	ErrEnrollmentNotFound       = errors.New("authz: enrollment not found")
	ErrEnrollmentExpired        = errors.New("authz: enrollment expired")
	ErrEnrollmentConsumed       = errors.New("authz: enrollment already redeemed")
	ErrEnrollmentRevoked        = errors.New("authz: enrollment revoked")
	ErrEnrollmentClientMismatch = errors.New("authz: client is not a candidate for this enrollment")
	ErrEnrollmentQuota          = errors.New("authz: enrollment quota exhausted")
)

// EnrollMintRequest is the shared, validated enrollment creation request used
// by the CLI, the Control Center, the relay management API, and the automatic
// initial-publication issuance path. One type + one normalization function
// means no surface can independently invent TTL, label, or scope policy
// (OCL-CLOSE-004).
type EnrollMintRequest struct {
	Label         string
	TTLSeconds    int
	AllowedScopes []string
}

// NormalizeEnrollmentTTL maps a requested TTL onto the shared enrollment
// policy: 0 selects the default; out-of-bounds values are rejected with
// ErrInvalidInput semantics (caller maps to HTTP 400).
func NormalizeEnrollmentTTL(ttlSeconds int) (time.Duration, error) {
	if ttlSeconds < 0 {
		return 0, fmt.Errorf("%w: ttl_seconds must not be negative", ErrInvalidInput)
	}
	if ttlSeconds == 0 {
		return DefaultEnrollmentTTL, nil
	}
	if ttlSeconds > int(MaxEnrollmentTTL/time.Second) {
		return 0, fmt.Errorf("%w: ttl_seconds exceeds maximum allowed (%d)", ErrInvalidInput, int(MaxEnrollmentTTL/time.Second))
	}
	ttl := time.Duration(ttlSeconds) * time.Second
	if ttl < MinEnrollmentTTL {
		return 0, fmt.Errorf("%w: ttl_seconds must be at least %d", ErrInvalidInput, int(MinEnrollmentTTL/time.Second))
	}
	if ttl > MaxEnrollmentTTL {
		return 0, fmt.Errorf("%w: ttl_seconds exceeds maximum allowed (%d)", ErrInvalidInput, int(MaxEnrollmentTTL/time.Second))
	}
	return ttl, nil
}

// ValidateEnrollmentLabel enforces the shared enrollment label bound. Labels
// are operator-facing names only and never contain secrets.
func ValidateEnrollmentLabel(label string) (string, error) {
	trimmed := strings.TrimSpace(label)
	if len(trimmed) > 64 {
		return "", fmt.Errorf("%w: enrollment label must be at most 64 characters", ErrInvalidInput)
	}
	for i := range trimmed {
		c := trimmed[i]
		if c < 0x20 || c == 0x7f {
			return "", fmt.Errorf("%w: enrollment label contains control characters", ErrInvalidInput)
		}
	}
	return trimmed, nil
}

// NormalizeEnrollmentScopes applies the shared scope ceiling: an empty request
// selects the conservative default grant scopes; anything else is normalized
// and validated non-empty.
func NormalizeEnrollmentScopes(scopes []string) ([]string, error) {
	canonical := NormalizeScopeList(scopes)
	if len(canonical) == 0 {
		canonical = DefaultGrantAllowedScopes()
	}
	if len(canonical) == 0 {
		return nil, fmt.Errorf("%w: invalid enrollment scopes", ErrInvalidInput)
	}
	return canonical, nil
}

// ConnectionIdentity is the canonical, stable OAuth identity for one
// established or onboarding connection alias (OCL-ENR-001). Every OAuth
// surface — PRM, AS metadata, /authorize, /token, /revoke, /jwks, and bearer
// admission — resolves and enforces this exact ResourceURL and IssuerURL.
type ConnectionIdentity struct {
	ConnectionID string
	TenantID     string
	RouteID      string
	ClientID     string
	ResourceURL  string
	IssuerURL    string
}

// ResolveConnectionIdentity builds the canonical ConnectionIdentity for an
// enrollment alias on a route. Consumption of temporary enrollment authority
// never mutates ResourceURL or IssuerURL.
func ResolveConnectionIdentity(enr *Enrollment, canonicalRouteURL, canonicalIssuerURL, rawCap string) ConnectionIdentity {
	id := ConnectionIdentity{
		ResourceURL: canonicalRouteURL + "/e/" + rawCap,
		IssuerURL:   canonicalIssuerURL + "/e/" + rawCap,
	}
	if enr != nil {
		id.ConnectionID = enr.ID
		id.TenantID = enr.TenantID
		id.RouteID = enr.RouteID
		id.ClientID = enr.ClaimedClientID
	}
	return id
}

// Enrollment represents a short-lived, single-use, owner-authorized connection
// enrollment capability bound to one exact (tenant, route) and scope ceiling.
// Only CapHash (SHA-256 hex) is ever persisted; raw capability secrets are
// never stored or logged.
//
// Security model (OCL-ENR-003): Possession of an unredeemed enrollment URL is
// the initial bearer authorization credential. Once redeemed at code exchange,
// enrollment authority is permanently consumed and the URL becomes only an
// opaque connection alias that NEVER grants tool access without a valid OAuth
// bearer credential belonging to ClaimedClientID.
type Enrollment struct {
	ID              string     `json:"enrollment_id"`
	CapHash         string     `json:"-"`
	TenantID        string     `json:"tenant_id"`
	RouteID         string     `json:"route_id"`
	OwnerKeyID      string     `json:"owner_key_id"`
	Label           string     `json:"label,omitempty"`
	AllowedScopes   []string   `json:"allowed_scopes"`
	State           string     `json:"state"`
	ClaimedClientID string     `json:"claimed_client_id,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       time.Time  `json:"expires_at"`
	ClaimedAt       *time.Time `json:"claimed_at,omitempty"`
	RedeemedAt      *time.Time `json:"redeemed_at,omitempty"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
}

// MintEnrollmentCapability mints a non-secret enrollment handle (enr_...),
// a 256-bit cryptographically random capability token (ecap_...), and its
// hex SHA-256 hash. Only the hash is persisted.
func MintEnrollmentCapability() (id, rawCap, capHash string, err error) {
	idBuf := make([]byte, 12)
	if _, err := rand.Read(idBuf); err != nil {
		return "", "", "", fmt.Errorf("authz: enrollment id: %w", err)
	}
	capBuf := make([]byte, 32)
	if _, err := rand.Read(capBuf); err != nil {
		return "", "", "", fmt.Errorf("authz: enrollment capability: %w", err)
	}
	id = "enr_" + base64.RawURLEncoding.EncodeToString(idBuf)
	rawCap = "ecap_" + base64.RawURLEncoding.EncodeToString(capBuf)
	capHash = HashSecret(rawCap)
	return id, rawCap, capHash, nil
}

// ValidEnrollmentCap validates the syntactic shape of an enrollment capability
// path segment (ecap_ + 32..80 URL-safe base64 characters).
func ValidEnrollmentCap(cap string) bool {
	if !strings.HasPrefix(cap, "ecap_") {
		return false
	}
	body := strings.TrimPrefix(cap, "ecap_")
	if len(body) < 32 || len(body) > 80 {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func isCapBodyByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

// RedactEnrollmentCap scrubs any raw or URL-encoded enrollment capability
// token (ecap_...) from URLs, logs, audit details, or error strings so
// capability secrets never leak across logging or diagnostic surfaces
// (OCL-ENR-004). Both the literal prefix and its URL-encoded form
// ("ecap%5F...", any hex case) are matched, and capability body bytes that
// arrive percent-encoded ("-", "_" -> %2D, %5F) are consumed too, so a fully
// encoded token can never slip past redaction (OCL-CLOSE-005).
func RedactEnrollmentCap(s string) string {
	const prefix = "ecap_"
	// findPrefix reports the next position >= from where a literal or
	// hex-encoded prefix begins, and its length.
	findPrefix := func(from int) (int, int, bool) {
		best, bestLen := -1, 0
		if idx := strings.Index(s[from:], prefix); idx >= 0 {
			best, bestLen = from+idx, len(prefix)
		}
		if idx := strings.Index(s[from:], "ecap%"); idx >= 0 {
			pos := from + idx
			if pos+6 <= len(s) {
				hi, ok1 := hexVal(s[pos+5])
				lo, ok2 := hexVal(s[pos+6])
				if ok1 && ok2 && hi*16+lo == 0x5f && (best < 0 || pos < best) {
					best, bestLen = pos, 7
				}
			}
		}
		// Fully percent-encoded prefix: "ecap" spelled as four hex-escape
		// sequences where each byte's hex nibble may be lower or upper
		// case (e.g. %65%43%41%50%5F), plus either case of the %5F
		// underscore escape.
		for _, encPrefix := range encodedPrefixVariants() {
			for _, tail := range []string{"%5f", "%5F"} {
				if idx := strings.Index(s[from:], encPrefix+tail); idx >= 0 {
					pos := from + idx
					if best < 0 || pos < best {
						best, bestLen = pos, len(encPrefix)+3
					}
				}
			}
		}
		if best < 0 {
			return 0, 0, false
		}
		return best, bestLen, true
	}
	// consumeBody consumes literal or percent-encoded capability body bytes.
	consumeBody := func(end int) (int, int) {
		start := end
		for end < len(s) {
			c := s[end]
			if isCapBodyByte(c) {
				end++
				continue
			}
			if c == '%' && end+2 < len(s) {
				hi, ok1 := hexVal(s[end+1])
				lo, ok2 := hexVal(s[end+2])
				if ok1 && ok2 && isCapBodyByte(byte(hi*16+lo)) {
					end += 3
					continue
				}
			}
			break
		}
		return end, end - start
	}
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		pos, plen, ok := findPrefix(i)
		if !ok {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i:pos])
		end, bodyLen := consumeBody(pos + plen)
		if bodyLen >= 16 {
			b.WriteString("[redacted]")
		} else {
			b.WriteString(s[pos:end])
		}
		i = end
	}
	return b.String()
}

func hexVal(c byte) (int, bool) {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0'), true
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10, true
	}
	return 0, false
}

// encodedPrefixVariants returns "ecap" spelled as four hex-escape
// sequences, every nibble-case combination, so a fully URL-encoded
// capability prefix cannot evade redaction (OCL-CLOSE-005).
func encodedPrefixVariants() []string {
	// Bytes of "ecap"; each with its lower- and upper-nibble-case spelling.
	bytes := [][2]string{
		{"%65", "%45"}, // e
		{"%63", "%43"}, // c
		{"%61", "%41"}, // a
		{"%70", "%50"}, // p
	}
	variants := make([]string, 0, 16)
	for m := range 16 {
		var b strings.Builder
		for i, pair := range bytes {
			b.WriteString(pair[(m>>uint(i))&1])
		}
		variants = append(variants, b.String())
	}
	return variants
}

// validateEnrollmentLifetime enforces the shared enrollment lifetime policy
// (MaxEnrollmentTTL 24h, MinEnrollmentTTL) on every creation and replacement
// surface (OCL-CLOSE-004, OCL-R28-011): no surface may invent its own bounds.
func validateEnrollmentLifetime(created, expires time.Time) error {
	ttl := expires.Sub(created)
	if ttl <= 0 {
		return fmt.Errorf("%w: enrollment expiry must be after creation", ErrInvalidInput)
	}
	if ttl < MinEnrollmentTTL {
		return fmt.Errorf("%w: enrollment ttl must be at least %d", ErrInvalidInput, int(MinEnrollmentTTL/time.Second))
	}
	if ttl > MaxEnrollmentTTL {
		return fmt.Errorf("%w: enrollment ttl exceeds maximum allowed (%d)", ErrInvalidInput, int(MaxEnrollmentTTL/time.Second))
	}
	return nil
}
