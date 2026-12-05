package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/B-A-M-N/ocliv/internal/setup"
)

func TestResolveMissingSetupInputsPartialFlagsAndMaskedToken(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("OCLIV_CONFIG_DIR", cfgDir)
	t.Setenv("DUCKDNS_TOKEN", "")
	t.Setenv("DYNV6_TOKEN", "")

	var out bytes.Buffer
	secretPrompted := false
	readSecret := func(prompt string) (string, error) {
		secretPrompted = true
		if !strings.Contains(prompt, "DuckDNS") {
			t.Fatalf("expected DuckDNS secret prompt, got %q", prompt)
		}
		return "super-secret-duck-token-123", nil
	}

	// Partial flags: hostname and edge already supplied, missing ACME email and token.
	res, err := resolveMissingSetupInputs(
		strings.NewReader("ops@example.test\n"),
		&out,
		readSecret,
		setup.Detection{Path: setup.PathDirectV4},
		setupState{},
		setupInputs{
			Hostname:     "mybox.duckdns.org",
			Edge:         "single-host",
			EdgeExplicit: true,
		},
	)
	if err != nil {
		t.Fatalf("resolveMissingSetupInputs err: %v", err)
	}
	if res.Cancelled {
		t.Fatal("expected resolveMissingSetupInputs not cancelled")
	}
	got := res.Inputs
	if !secretPrompted {
		t.Fatal("expected masked secret prompt for missing DuckDNS token")
	}
	if got.Hostname != "mybox.duckdns.org" || got.ACMEEmail != "ops@example.test" {
		t.Fatalf("unexpected resolved inputs: %+v", got)
	}
	if got.TokenFile == "" {
		t.Fatal("expected persisted 0600 token file path")
	}
	fi, err := os.Stat(got.TokenFile)
	if err != nil {
		t.Fatalf("stat token file: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode = %o, want 0600", fi.Mode().Perm())
	}
	rawTok, err := readSecretFileStrict(got.TokenFile)
	if err != nil || rawTok != "super-secret-duck-token-123" {
		t.Fatalf("readSecretFileStrict = (%q, %v)", rawTok, err)
	}
	if strings.Contains(out.String(), "super-secret-duck-token-123") {
		t.Fatalf("secret leaked into interactive stdout: %s", out.String())
	}

	// OCL-R13-013: Persisted non-default DataDir MUST resume when --data-dir was
	// not explicitly passed, while explicit --data-dir overrides persisted state.
	prev := setupState{
		Hostname:    got.Hostname,
		EdgeMode:    "wildcard",
		ACMEEmail:   got.ACMEEmail,
		DNSProvider: "cloudflare",
		DNSEnvName:  "CLOUDFLARE_API_TOKEN",
		OutDir:      filepath.Join(cfgDir, "out"),
		DataDir:     "/srv/custom-ocliv-data",
	}
	resumed := mergeSetupInputPrecedence(
		setupInputs{DataDir: "/var/lib/ocliv", Edge: "auto"},
		prev, true, setupExplicitFlags{},
	)
	if resumed.DataDir != "/srv/custom-ocliv-data" {
		t.Fatalf("expected persisted DataDir to resume, got %q", resumed.DataDir)
	}
	overridden := mergeSetupInputPrecedence(
		setupInputs{DataDir: "/srv/override-data", Edge: "auto"},
		prev, true, setupExplicitFlags{DataDir: true},
	)
	if overridden.DataDir != "/srv/override-data" {
		t.Fatalf("expected explicit --data-dir to win over persisted, got %q", overridden.DataDir)
	}

	// OCL-R13-014: Custom non-DDNS domain with wildcard+cloudflare must NOT
	// prompt for a dynamic DNS token, ONLY for the ACME DNS-01 credential.
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	var prompts []string
	resCF, err := resolveMissingSetupInputs(
		strings.NewReader(""),
		&out,
		func(prompt string) (string, error) {
			prompts = append(prompts, prompt)
			return "cf-dns01-secret", nil
		},
		setup.Detection{Path: setup.PathDirectV4},
		setupState{},
		setupInputs{
			Hostname:     "relay.example.com",
			Edge:         "wildcard",
			EdgeExplicit: true,
			ACMEEmail:    "ops@example.com",
			DNSProvider:  "cloudflare",
		},
	)
	if err != nil {
		t.Fatalf("wildcard cloudflare resolve failed: %v", err)
	}
	if len(prompts) != 1 || !strings.Contains(prompts[0], "ACME DNS-01") || !strings.Contains(prompts[0], "CLOUDFLARE_API_TOKEN") {
		t.Fatalf("expected only ACME DNS-01 prompt for custom domain, got %#v", prompts)
	}
	if resCF.Inputs.DNS01TokenFile == "" || resCF.Inputs.TokenFile != "" {
		t.Fatalf("expected separate DNS01TokenFile and empty DDNS TokenFile, got %+v", resCF.Inputs)
	}

	// OCL-R13-015: Credential read error MUST propagate, never silently succeed.
	if _, err := resolveMissingSetupInputs(
		strings.NewReader(""),
		&out,
		func(string) (string, error) { return "", errors.New("tty read failed") },
		setup.Detection{Path: setup.PathDirectV4},
		setupState{},
		setupInputs{
			Hostname:     "relay.example.com",
			Edge:         "wildcard",
			EdgeExplicit: true,
			ACMEEmail:    "ops@example.com",
			DNSProvider:  "cloudflare",
		},
	); err == nil {
		t.Fatal("expected credential read error to propagate")
	}

	// Checkpoint persistence never leaks raw secrets.
	st := setupState{
		Hostname:       got.Hostname,
		EdgeMode:       "wildcard",
		ACMEEmail:      got.ACMEEmail,
		DNSProvider:    "duckdns",
		DNSEnvName:     "DUCKDNS_API_TOKEN",
		OutDir:         filepath.Join(cfgDir, "out"),
		DataDir:        filepath.Join(cfgDir, "data"),
		CompletedStage: stageDNSUpdated,
	}
	if err := saveSetupState(st); err != nil {
		t.Fatalf("saveSetupState: %v", err)
	}
	loaded, ok, err := loadSetupStateStrict()
	if err != nil || !ok {
		t.Fatalf("loadSetupStateStrict: ok=%v err=%v", ok, err)
	}
	if loaded.DNSEnvName != "DUCKDNS_API_TOKEN" || loaded.DataDir != st.DataDir || loaded.DNSProvider != "duckdns" {
		t.Fatalf("checkpoint lost fields on reload: %+v", loaded)
	}
	statePath, _ := setupStatePath()
	rawState, _ := os.ReadFile(statePath)
	if strings.Contains(string(rawState), "super-secret-duck-token-123") || strings.Contains(string(rawState), "cf-dns01-secret") {
		t.Fatal("raw DNS secret leaked into setup-state.json")
	}
}
