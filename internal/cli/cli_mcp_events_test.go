package cli

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/B-A-M-N/ocliv/internal/apperr"
)

func TestPublicationContextRejectsMismatches(t *testing.T) {
	t.Setenv("OCLIV_RETIRED_RELAY_HOSTS", "retired.example.com")
	ctx := PublicationContext{
		RelayURL:       "https://relay.fixture-ocliv.test",
		RelayOrigin:    "https://relay.fixture-ocliv.test",
		Profile:        "default",
		OwnerKeyID:     "key-1",
		ServiceName:    "my-tools",
		AuthMode:       "ocliv-managed",
		IngressProfile: "managed-oauth",
		LocalBackend:   "http://127.0.0.1:8765/mcp",
	}

	if err := ctx.validateRegistrationResponse("abc123", "https://relay.fixture-ocliv.test/r/abc123/mcp", "managed-oauth"); err != nil {
		t.Fatalf("valid registration rejected: %v", err)
	}

	cases := []struct {
		name     string
		routeID  string
		routeURL string
		auth     string
	}{
		{"retired funnel", "abc123", "https://retired.example.com/r/abc123/mcp", "managed-oauth"},
		{"foreign origin", "abc123", "https://evil.example/r/abc123/mcp", "managed-oauth"},
		{"profile mismatch", "abc123", "https://relay.fixture-ocliv.test/r/abc123/mcp", "upstream-oauth"},
		{"route id mismatch", "abc123", "https://relay.fixture-ocliv.test/r/other999/mcp", "managed-oauth"},
		{"non-https", "abc123", "http://relay.fixture-ocliv.test/r/abc123/mcp", "managed-oauth"},
		{"userinfo", "abc123", "https://user@relay.fixture-ocliv.test/r/abc123/mcp", "managed-oauth"},
		{"query", "abc123", "https://relay.fixture-ocliv.test/r/abc123/mcp?x=1", "managed-oauth"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ctx.validateRegistrationResponse(tc.routeID, tc.routeURL, tc.auth); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestValidateRelayTargetRejectsRetiredFunnel(t *testing.T) {
	t.Setenv("OCLIV_RETIRED_RELAY_HOSTS", "retired.example.com")
	if _, err := validateRelayTarget("https://retired.example.com"); err == nil {
		t.Fatal("expected retired Funnel relay URL to be rejected")
	}
	orig, err := validateRelayTarget("https://FIXTURE-OCLIV.dynv6.net:8443/path")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if orig != "https://fixture-ocliv.dynv6.net:8443" {
		t.Fatalf("got origin %q, want https://fixture-ocliv.dynv6.net:8443", orig)
	}
}

func TestRetiredRelayUpgradePolicy(t *testing.T) {
	old := retiredRelayFingerprints
	retiredRelayFingerprints = fmt.Sprintf("%x", sha256.Sum256([]byte("previous.example.com")))
	t.Cleanup(func() { retiredRelayFingerprints = old })
	t.Setenv("OCLIV_RETIRED_RELAY_HOSTS", "")
	if _, err := validateRelayTarget("https://PREVIOUS.Example.com.:443"); err == nil {
		t.Fatal("the upgrade lost the legacy denial with an empty environment")
	}

	t.Setenv("OCLIV_RETIRED_RELAY_HOSTS", "  retired.example.com., Other.example.com ")
	for _, relay := range []string{"https://previous.example.com", "https://RETIRED.example.com:443", "https://other.example.com."} {
		if _, err := validateRelayTarget(relay); err == nil {
			t.Fatalf("retired relay accepted: %s", relay)
		}
	}
	if _, err := validateRelayTarget("https://relay.example.com"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OCLIV_RETIRED_RELAY_HOSTS", "https://retired.example.com")
	if _, err := validateRelayTarget("https://relay.example.com"); err == nil {
		t.Fatal("malformed retirement policy was ignored")
	}
}

func TestPublishUpgradeKeepsInstalledRetirements(t *testing.T) {
	legacy := os.Getenv("OCLIV_TEST_LEGACY_RETIRED_HOST")
	if legacy == "" {
		t.Skip("operator-supplied original deployment fixture unavailable")
	}
	t.Setenv("OCLIV_RETIRED_RELAY_HOSTS", "")
	seedEnrolledProfileForTest(t, "https://"+legacy)
	t.Setenv("OCLIV_RELAY_URL", "")
	_, _, cfgPath, err := agentFiles()
	if err != nil {
		t.Fatal(err)
	}
	// This fixture models the persisted config emitted by enrollment.
	if err := os.WriteFile(cfgPath, []byte("relay_url = \"https://"+legacy+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if resolveMCPRelay("") != "https://"+legacy {
		t.Fatal("the publisher did not load the existing relay configuration")
	}
	if code := cmdMCPPublish([]string{"--local", "http://127.0.0.1:18777/mcp", "--auth", "ocliv-managed"}); code != apperr.ExitCLIValidation {
		t.Fatalf("retired persisted relay was not denied before I/O: exit %d", code)
	}
}

func TestEventEmitterFormat(t *testing.T) {
	em := eventEmitter{
		enabled: true,
		ctx: PublicationContext{
			RelayURL:       "https://relay.test",
			Profile:        "default",
			OwnerKeyID:     "k123",
			ServiceName:    "svc1",
			AuthMode:       "ocliv-managed",
			IngressProfile: "managed-oauth",
		},
	}
	ev := PublicationEvent{
		Event:          EventPublicationReady,
		ServiceName:    em.ctx.ServiceName,
		PublicationID:  "route-1",
		PublicURL:      "https://relay.test/r/route-1/mcp",
		RelayURL:       em.ctx.RelayURL,
		OwnerKeyID:     em.ctx.OwnerKeyID,
		LeaseID:        "lease-1",
		AuthMode:       em.ctx.AuthMode,
		IngressProfile: em.ctx.IngressProfile,
		Verified:       true,
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{`"event":"publication_ready"`, `"service_name":"svc1"`, `"publication_id":"route-1"`, `"verified":true`} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %s in %s", want, s)
		}
	}
}
