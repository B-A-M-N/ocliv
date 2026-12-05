package authz

import (
	"testing"
	"time"
)

// OCL-R28-016: shared TTL validation — one contract for CLI, relay, and
// Control Center surfaces.
func TestValidateAgentCredentialTTLSeconds(t *testing.T) {
	d, err := ValidateAgentCredentialTTLSeconds(nil)
	if err != nil || d != DefaultAgentCredentialTTL {
		t.Fatalf("nil must select default: %v %v", d, err)
	}
	for _, sec := range []int64{60, 3600, int64(MaxAgentCredentialTTL / time.Second)} {
		d, err := ValidateAgentCredentialTTLSeconds(&sec)
		if err != nil || d != time.Duration(sec)*time.Second {
			t.Fatalf("explicit %ds must resolve: %v %v", sec, d, err)
		}
	}
	for _, sec := range []int64{0, 1, 59, -1, int64(MaxAgentCredentialTTL/time.Second) + 1} {
		sec := sec
		if _, err := ValidateAgentCredentialTTLSeconds(&sec); err == nil {
			t.Fatalf("%ds must be rejected", sec)
		}
	}
}
