package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/B-A-M-N/ocliv/internal/setup"
)

// TestAuditR14_013_014_DNS01CredentialConsumptionAndResolutionGate qualifies:
//   - OCL-R14-013: An ACME DNS-01 credential acquired through guided setup is
//     stored as a protected 0600 file reference, carried into setupState
//     (without secret leakage), planned in PlanBootstrap, and consumed by
//     setup.InstallCaddyDNS01EnvTo into Caddy's 0600 EnvironmentFile + drop-in.
//   - OCL-R14-014: evaluateSetupResolutionGate blocks automated execution when
//     required inputs are missing or the interaction is cancelled.
func TestAuditR14_013_014_DNS01CredentialConsumptionAndResolutionGate(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("CLOUDFLARE_API_TOKEN", "")

	const secretVal = "cf-dns01-super-secret-token-r14"

	// 1. Acquire DNS-01 credential via guided resolver.
	in := strings.NewReader("3\nexample.com\nops@example.com\ncloudflare\n")
	var out bytes.Buffer
	res, err := resolveMissingSetupInputs(
		in,
		&out,
		func(prompt string) (string, error) {
			return secretVal, nil
		},
		setup.Detection{Path: setup.PathDirectV4},
		setupState{},
		setupInputs{Edge: "auto"},
	)
	if err != nil {
		t.Fatalf("resolveMissingSetupInputs: %v", err)
	}
	if proceed, blocker := evaluateSetupResolutionGate(res); !proceed {
		t.Fatalf("expected complete resolution to pass gate, got blocker=%q missing=%v", blocker, res.Missing)
	}
	if res.Inputs.DNS01TokenFile == "" {
		t.Fatal("expected DNS01TokenFile reference to be populated")
	}
	// Secret must NEVER appear in stdout diagnostics or serialized setupState!
	if strings.Contains(out.String(), secretVal) {
		t.Fatalf("DNS-01 secret leaked to resolver stdout: %s", out.String())
	}
	st := setupState{
		Hostname:       res.Inputs.Hostname,
		EdgeMode:       res.Inputs.Edge,
		DNSProvider:    res.Inputs.DNSProvider,
		DNSEnvName:     res.Inputs.DNSEnvName,
		DNS01TokenFile: res.Inputs.DNS01TokenFile,
	}
	rawState, _ := json.Marshal(st)
	if strings.Contains(string(rawState), secretVal) {
		t.Fatalf("DNS-01 secret leaked into setupState JSON: %s", string(rawState))
	}

	// 2. PlanBootstrap must include the DNS-01 credential installation step
	//    ordered before Caddy activation/reload.
	steps, block := setup.PlanBootstrap(setup.BootstrapEnv{
		AsRoot:            true,
		CaddyPresent:      true,
		CaddyHasDNSModule: true,
		DNSProvider:       res.Inputs.DNSProvider,
		DNS01EnvName:      res.Inputs.DNSEnvName,
		DNS01TokenFile:    res.Inputs.DNS01TokenFile,
		Path:              setup.PathDirectV4,
		Hostname:          res.Inputs.Hostname,
		DeployDir:         t.TempDir(),
		DataDir:           t.TempDir(),
	})
	if block != "" {
		t.Fatalf("unexpected bootstrap block: %s", block)
	}
	dnsStepIdx, reloadIdx := -1, -1
	for i, s := range steps {
		if s.Title == "install Caddy DNS-01 credential" {
			dnsStepIdx = i
		}
		if s.Title == "activate and reload Caddy" {
			reloadIdx = i
		}
	}
	if dnsStepIdx < 0 || reloadIdx < 0 || dnsStepIdx >= reloadIdx {
		t.Fatalf("expected 'install Caddy DNS-01 credential' before 'activate and reload Caddy', got dnsStepIdx=%d reloadIdx=%d", dnsStepIdx, reloadIdx)
	}

	// 3. Provisioning adapter consumes the protected credential file and writes
	//    a managed 0600 Caddy EnvironmentFile + systemd drop-in and reloads systemd.
	tmpEtc := t.TempDir()
	envOut := filepath.Join(tmpEtc, "caddy-dns01.env")
	dropIn := filepath.Join(tmpEtc, "ocliv-dns01.conf")
	reloaded := 0
	if err := setup.InstallCaddyDNS01EnvWithReload(res.Inputs.DNSEnvName, res.Inputs.DNS01TokenFile, envOut, dropIn, func() error {
		reloaded++
		return nil
	}); err != nil {
		t.Fatalf("InstallCaddyDNS01EnvWithReload: %v", err)
	}
	if reloaded != 1 {
		t.Fatalf("expected systemd daemon-reload once, got %d", reloaded)
	}
	fi, err := os.Stat(envOut)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 env file, got mode=%v err=%v", fi.Mode().Perm(), err)
	}
	envRaw, _ := os.ReadFile(envOut)
	if !strings.Contains(string(envRaw), setup.ManagedMarker) || !strings.Contains(string(envRaw), "CLOUDFLARE_API_TOKEN="+secretVal+"\n") {
		t.Fatalf("unexpected Caddy env file content: %q", string(envRaw))
	}
	dropInRaw, _ := os.ReadFile(dropIn)
	if !strings.Contains(string(dropInRaw), "EnvironmentFile="+envOut) {
		t.Fatalf("unexpected Caddy drop-in content: %q", string(dropInRaw))
	}

	// 4. OCL-R14-014: Missing required input or Cancelled MUST block gate!
	if proceed, blocker := evaluateSetupResolutionGate(SetupResolutionResult{Cancelled: true}); proceed || blocker != "setup_cancelled" {
		t.Fatalf("cancelled result bypassed gate: proceed=%v blocker=%q", proceed, blocker)
	}
	if proceed, blocker := evaluateSetupResolutionGate(SetupResolutionResult{Missing: []string{"acme_dns01_credential"}}); proceed || !strings.Contains(blocker, "acme_dns01_credential") {
		t.Fatalf("missing required DNS-01 credential bypassed gate: proceed=%v blocker=%q", proceed, blocker)
	}
}
