package relay

import (
	"sync"
	"time"

	"github.com/B-A-M-N/ocliv/internal/limits"
	"github.com/B-A-M-N/ocliv/internal/metrics"
)

// defaultMaxNoncesPerKey caps simultaneous outstanding challenges for one
// enrolled agent key so one noisy or compromised key cannot starve others
// (OCL-SEC-003).
const defaultMaxNoncesPerKey = 256

// challengeRecord binds an issued challenge nonce to its exact agent key and
// tenant so another identity can neither consume nor spoof it (OCL-SEC-003).
type challengeRecord struct {
	KeyID     string
	TenantID  string
	ExpiresAt time.Time
}

// nonceCache owns the challenge/handshake replay cache: nonce -> challengeRecord.
// It is the only holder of this map and mutex. The session registry
// (relay_registry.go) is a separate lock domain; the two locks are never
// held at the same time, so no lock ordering exists to violate.
//
// Semantics preserved from the inline Server implementation:
//   - reserve sweeps expired entries, enforces per-key and global caps, and
//     fails closed when saturated (challenge floods cannot grow the map, G08).
//   - peek verifies key/tenant/expiry without consuming, so an invalid
//     signature cannot burn another agent's challenge.
//   - consume deletes exactly once for the matching key/tenant: a replayed
//     nonce is rejected (B07).
type nonceCache struct {
	mu        sync.Mutex
	m         map[string]challengeRecord
	perKey    map[string]int
	maxPerKey int
}

func newNonceCache() nonceCache {
	return nonceCache{
		m:         map[string]challengeRecord{},
		perKey:    map[string]int{},
		maxPerKey: defaultMaxNoncesPerKey,
	}
}

func (c *nonceCache) deleteLocked(nonce string, rec challengeRecord) {
	delete(c.m, nonce)
	if rec.KeyID != "" {
		if n := c.perKey[rec.KeyID] - 1; n <= 0 {
			delete(c.perKey, rec.KeyID)
		} else {
			c.perKey[rec.KeyID] = n
		}
	}
}

func (c *nonceCache) sweepLocked(now time.Time) {
	for n, rec := range c.m {
		if now.After(rec.ExpiresAt) {
			c.deleteLocked(n, rec)
		}
	}
}

// reserve records nonce bound to keyID and tenantID with expiry. It reports
// false when the global table or per-key cap is full after sweeping expired entries.
func (c *nonceCache) reserve(nonce, keyID, tenantID string, exp time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepLocked(time.Now())
	if len(c.m) >= limits.MaxNonceEntries {
		metrics.Global.NonceEntries.Store(int64(len(c.m)))
		return false
	}
	capPerKey := c.maxPerKey
	if capPerKey <= 0 {
		capPerKey = defaultMaxNoncesPerKey
	}
	if keyID != "" && c.perKey[keyID] >= capPerKey {
		metrics.Global.NonceEntries.Store(int64(len(c.m)))
		return false
	}
	c.m[nonce] = challengeRecord{
		KeyID:     keyID,
		TenantID:  tenantID,
		ExpiresAt: exp,
	}
	if keyID != "" {
		c.perKey[keyID]++
	}
	metrics.Global.NonceEntries.Store(int64(len(c.m)))
	return true
}

// size reports the table cardinality for tests and metrics.
func (c *nonceCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// peek verifies that nonce exists, has not expired, and is bound to keyID and
// tenantID without consuming it.
func (c *nonceCache) peek(nonce, keyID, tenantID string) (challengeRecord, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.m[nonce]
	if !ok {
		return challengeRecord{}, false
	}
	if time.Now().After(rec.ExpiresAt) {
		c.deleteLocked(nonce, rec)
		metrics.Global.NonceEntries.Store(int64(len(c.m)))
		return challengeRecord{}, false
	}
	if rec.KeyID != keyID || rec.TenantID != tenantID {
		return challengeRecord{}, false
	}
	return rec, true
}

// consume atomically deletes nonce iff it exists and is bound to keyID and
// tenantID, reporting its expiry. A missing, mismatched, or already-consumed
// nonce reports false without deleting another agent's entry.
func (c *nonceCache) consume(nonce, keyID, tenantID string) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.m[nonce]
	if !ok {
		return time.Time{}, false
	}
	if rec.KeyID != keyID || rec.TenantID != tenantID {
		return time.Time{}, false
	}
	c.deleteLocked(nonce, rec)
	metrics.Global.NonceEntries.Store(int64(len(c.m)))
	return rec.ExpiresAt, true
}
