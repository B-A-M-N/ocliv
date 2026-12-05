package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"

	"github.com/B-A-M-N/ocliv/internal/setup"
)

func stdinIsTTY() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

// readMaskedSecretTTY reads a credential from the terminal without echoing it.
func readMaskedSecretTTY(out io.Writer, prompt string) (string, error) {
	fmt.Fprint(out, prompt)
	raw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(out)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// setupInputs holds the mutable inputs resolved across CLI flags, prior
// non-secret checkpoints, and interactive guided prompting (UX-001..UX-003).
type setupInputs struct {
	Hostname       string
	Edge           string
	EdgeExplicit   bool
	ACMEEmail      string
	DNSProvider    string
	DNSEnvName     string
	TokenFile      string
	DNS01TokenFile string
	OutDir         string
	DataDir        string
}

// setupExplicitFlags tracks which flags were explicitly passed on the current
// CLI invocation so canonical precedence (Explicit CLI > Compatible Checkpoint
// > Recommended Default) never lets a non-empty default mask persisted state
// (OCL-R13-013).
type setupExplicitFlags struct {
	Hostname       bool
	Edge           bool
	ACMEEmail      bool
	DNSProvider    bool
	DNSEnvName     bool
	TokenFile      bool
	DNS01TokenFile bool
	OutDir         bool
	DataDir        bool
}

// mergeSetupInputPrecedence applies canonical precedence:
// Explicit current CLI input > Compatible persisted setup input > Default.
func mergeSetupInputPrecedence(cur setupInputs, prev setupState, hasPrev bool, flags setupExplicitFlags) setupInputs {
	res := cur
	if hasPrev {
		if !flags.Hostname && prev.Hostname != "" {
			res.Hostname = prev.Hostname
		}
		if !flags.ACMEEmail && prev.ACMEEmail != "" {
			res.ACMEEmail = prev.ACMEEmail
		}
		if !flags.Edge && prev.EdgeMode != "" {
			res.Edge = prev.EdgeMode
		}
		if !flags.DNSProvider && prev.DNSProvider != "" {
			res.DNSProvider = prev.DNSProvider
		}
		if !flags.DNSEnvName && prev.DNSEnvName != "" {
			res.DNSEnvName = prev.DNSEnvName
		}
		if !flags.DNS01TokenFile && prev.DNS01TokenFile != "" {
			res.DNS01TokenFile = prev.DNS01TokenFile
		}
		if !flags.OutDir && prev.OutDir != "" {
			res.OutDir = prev.OutDir
		}
		if !flags.DataDir && prev.DataDir != "" {
			res.DataDir = prev.DataDir
		}
	}
	if res.DataDir == "" {
		res.DataDir = "/var/lib/ocliv"
	}
	if res.Edge == "" {
		res.Edge = "auto"
	}
	if !flags.TokenFile && res.TokenFile == "" && res.Hostname != "" && needsDynamicDNSToken(res.Hostname) {
		if tokPath, perr := defaultSetupTokenPath(res.Hostname); perr == nil {
			if _, serr := readSecretFileStrict(tokPath); serr == nil {
				res.TokenFile = tokPath
			}
		}
	}
	return res
}

// CredentialReference describes one distinct credential requirement resolved
// during guided setup (OCL-R13-014, OCL-R13-015).
type CredentialReference struct {
	Purpose  string // "dynamic_dns" | "acme_dns01"
	Provider string
	EnvVar   string
	Path     string
	Status   string // "existing" | "saved" | "skipped" | "not_required"
}

// SetupResolutionResult reports the structured outcome of guided input
// resolution, separating user cancellation/skips from persistence errors
// (OCL-R13-015).
type SetupResolutionResult struct {
	Inputs         setupInputs
	Missing        []string
	CredentialRefs []CredentialReference
	Cancelled      bool
}

func needsDynamicDNSToken(hostname string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	return setup.IsDuckDNSZone(h) || strings.HasSuffix(h, ".dynv6.net") || h == "dynv6.net"
}

func defaultDNS01EnvVar(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "cloudflare":
		return "CLOUDFLARE_API_TOKEN"
	case "duckdns":
		return "DUCKDNS_API_TOKEN"
	case "route53":
		return "AWS_ACCESS_KEY_ID"
	case "digitalocean":
		return "DO_AUTH_TOKEN"
	default:
		if p := strings.ToUpper(strings.TrimSpace(provider)); p != "" {
			return p + "_API_TOKEN"
		}
		return ""
	}
}

func defaultSetupTokenPath(hostname string) (string, error) {
	base := "/var/lib/ocliv"
	if os.Geteuid() != 0 || os.Getenv("OCLIV_CONFIG_DIR") != "" {
		dir, _, _, err := agentFiles()
		if err != nil {
			return "", err
		}
		base = dir
	}
	name := "dynv6.token"
	if setup.IsDuckDNSZone(hostname) {
		name = "duckdns.token"
	}
	return filepath.Join(base, name), nil
}

func defaultDNS01TokenPath(provider string) (string, error) {
	base := "/var/lib/ocliv"
	if os.Geteuid() != 0 || os.Getenv("OCLIV_CONFIG_DIR") != "" {
		dir, _, _, err := agentFiles()
		if err != nil {
			return "", err
		}
		base = dir
	}
	clean := strings.ToLower(strings.TrimSpace(provider))
	if clean == "" {
		clean = "dns01"
	}
	return filepath.Join(base, "dns01-"+clean+".token"), nil
}

func hasDNSTokenAvailable(tokenFile, hostname string) bool {
	if !needsDynamicDNSToken(hostname) {
		return true
	}
	if strings.TrimSpace(tokenFile) != "" {
		if _, err := readSecretFileStrict(tokenFile); err == nil {
			return true
		}
	}
	envVar := "DYNV6_TOKEN"
	if setup.IsDuckDNSZone(hostname) {
		envVar = "DUCKDNS_TOKEN"
	}
	return strings.TrimSpace(os.Getenv(envVar)) != ""
}

// resolveMissingSetupInputs fills ONLY the missing setup inputs interactively,
// even when the caller supplied partial flags. Dynamic DNS update credentials
// and ACME DNS-01 provider credentials are modeled separately (OCL-R13-014),
// and credential read/persistence failures are returned as explicit errors
// rather than silently ignored (OCL-R13-015).
func resolveMissingSetupInputs(
	in io.Reader,
	out io.Writer,
	readSecret func(prompt string) (string, error),
	d setup.Detection,
	prev setupState,
	cur setupInputs,
) (SetupResolutionResult, error) {
	br := bufio.NewReader(in)
	result := SetupResolutionResult{Inputs: cur}

	// Step 1: Resolve edge mode and hostname if hostname is missing.
	if strings.TrimSpace(result.Inputs.Hostname) == "" {
		h, e, ok := promptInteractiveSetup(br, out, d, prev, result.Inputs.EdgeExplicit, result.Inputs.Edge)
		if !ok {
			result.Cancelled = true
			result.Missing = append(result.Missing, "hostname")
			return result, nil
		}
		result.Inputs.Hostname = h
		result.Inputs.Edge = e
		result.Inputs.EdgeExplicit = true
	}

	// Step 2: Resolve ACME email if missing (needed for automated HTTPS setup).
	if strings.TrimSpace(result.Inputs.ACMEEmail) == "" {
		defEmail := strings.TrimSpace(prev.ACMEEmail)
		if defEmail != "" {
			fmt.Fprintf(out, "ACME email for Let's Encrypt certificates [%s]: ", defEmail)
		} else {
			fmt.Fprint(out, "ACME email for Let's Encrypt certificates (blank to skip HTTPS install): ")
		}
		line, err := br.ReadString('\n')
		trimmed := strings.TrimSpace(line)
		if err == nil || trimmed != "" {
			if trimmed == "" {
				trimmed = defEmail
			}
			if trimmed != "" {
				result.Inputs.ACMEEmail = trimmed
			} else {
				result.Missing = append(result.Missing, "acme_email")
			}
		} else {
			result.Missing = append(result.Missing, "acme_email")
		}
	}

	// Step 3: For wildcard edge mode, resolve ACME DNS-01 provider if missing.
	if result.Inputs.Edge == "wildcard" && strings.TrimSpace(result.Inputs.DNSProvider) == "" {
		defProv := strings.TrimSpace(prev.DNSProvider)
		if defProv == "" && setup.IsDuckDNSZone(result.Inputs.Hostname) {
			defProv = "duckdns"
		}
		if defProv != "" {
			fmt.Fprintf(out, "Caddy DNS-01 provider [%s]: ", defProv)
		} else {
			fmt.Fprint(out, "Caddy DNS-01 provider (e.g. cloudflare, duckdns, route53; blank to skip): ")
		}
		line, err := br.ReadString('\n')
		trimmed := strings.TrimSpace(line)
		if err == nil || trimmed != "" {
			if trimmed == "" {
				trimmed = defProv
			}
			if trimmed != "" {
				result.Inputs.DNSProvider = trimmed
			} else {
				result.Missing = append(result.Missing, "dns_provider")
			}
		} else {
			result.Missing = append(result.Missing, "dns_provider")
		}
	}

	// Step 4A (OCL-R13-014): Dynamic DNS update token ONLY for dynv6/duckdns zones.
	if needsDynamicDNSToken(result.Inputs.Hostname) {
		providerName := "dynv6"
		envVar := "DYNV6_TOKEN"
		label := "dynv6 HTTP token"
		if setup.IsDuckDNSZone(result.Inputs.Hostname) {
			providerName = "duckdns"
			envVar = "DUCKDNS_TOKEN"
			label = "DuckDNS token"
		}
		if hasDNSTokenAvailable(result.Inputs.TokenFile, result.Inputs.Hostname) {
			result.CredentialRefs = append(result.CredentialRefs, CredentialReference{
				Purpose:  "dynamic_dns",
				Provider: providerName,
				EnvVar:   envVar,
				Path:     result.Inputs.TokenFile,
				Status:   "existing",
			})
		} else if readSecret != nil {
			secret, err := readSecret(fmt.Sprintf("%s for %s (input hidden): ", label, result.Inputs.Hostname))
			if err != nil {
				return result, fmt.Errorf("read %s: %w", label, err)
			}
			secret = strings.TrimSpace(secret)
			if secret == "" {
				result.Missing = append(result.Missing, "dynamic_dns_token")
				result.CredentialRefs = append(result.CredentialRefs, CredentialReference{
					Purpose:  "dynamic_dns",
					Provider: providerName,
					EnvVar:   envVar,
					Status:   "skipped",
				})
			} else {
				tokPath, perr := defaultSetupTokenPath(result.Inputs.Hostname)
				if perr != nil {
					return result, fmt.Errorf("resolve %s path: %w", label, perr)
				}
				if werr := writeAtomic0600(tokPath, secret+"\n"); werr != nil {
					return result, fmt.Errorf("persist %s to %s: %w", label, tokPath, werr)
				}
				result.Inputs.TokenFile = tokPath
				result.CredentialRefs = append(result.CredentialRefs, CredentialReference{
					Purpose:  "dynamic_dns",
					Provider: providerName,
					EnvVar:   envVar,
					Path:     tokPath,
					Status:   "saved",
				})
				fmt.Fprintf(out, "Saved %s to %s (mode 0600)\n", label, tokPath)
			}
		}
	} else {
		result.CredentialRefs = append(result.CredentialRefs, CredentialReference{
			Purpose: "dynamic_dns",
			Status:  "not_required",
		})
	}

	// Step 4B (OCL-R13-014, OCL-R14-013): ACME DNS-01 credential ONLY for
	// wildcard edge with a configured DNS-01 provider (separate from dynamic
	// DNS update credentials).
	if result.Inputs.Edge == "wildcard" && strings.TrimSpace(result.Inputs.DNSProvider) != "" {
		envVar := strings.TrimSpace(result.Inputs.DNSEnvName)
		if envVar == "" {
			envVar = defaultDNS01EnvVar(result.Inputs.DNSProvider)
			result.Inputs.DNSEnvName = envVar
		}
		if strings.TrimSpace(result.Inputs.DNS01TokenFile) != "" {
			if _, serr := os.Stat(result.Inputs.DNS01TokenFile); serr == nil {
				result.CredentialRefs = append(result.CredentialRefs, CredentialReference{
					Purpose:  "acme_dns01",
					Provider: result.Inputs.DNSProvider,
					EnvVar:   envVar,
					Path:     result.Inputs.DNS01TokenFile,
					Status:   "existing",
				})
				goto doneDNS01
			}
		}
		if envVar != "" && strings.TrimSpace(os.Getenv(envVar)) != "" {
			result.CredentialRefs = append(result.CredentialRefs, CredentialReference{
				Purpose:  "acme_dns01",
				Provider: result.Inputs.DNSProvider,
				EnvVar:   envVar,
				Status:   "existing",
			})
		} else if readSecret != nil {
			secret, err := readSecret(fmt.Sprintf("ACME DNS-01 credential (%s for %s, input hidden): ", envVar, result.Inputs.DNSProvider))
			if err != nil {
				return result, fmt.Errorf("read ACME DNS-01 credential (%s): %w", envVar, err)
			}
			secret = strings.TrimSpace(secret)
			if secret == "" {
				result.Missing = append(result.Missing, "acme_dns01_credential")
				result.CredentialRefs = append(result.CredentialRefs, CredentialReference{
					Purpose:  "acme_dns01",
					Provider: result.Inputs.DNSProvider,
					EnvVar:   envVar,
					Status:   "skipped",
				})
			} else {
				tokPath, perr := defaultDNS01TokenPath(result.Inputs.DNSProvider)
				if perr != nil {
					return result, fmt.Errorf("resolve ACME DNS-01 credential path: %w", perr)
				}
				if werr := writeAtomic0600(tokPath, secret+"\n"); werr != nil {
					return result, fmt.Errorf("persist ACME DNS-01 credential to %s: %w", tokPath, werr)
				}
				result.Inputs.DNS01TokenFile = tokPath
				result.CredentialRefs = append(result.CredentialRefs, CredentialReference{
					Purpose:  "acme_dns01",
					Provider: result.Inputs.DNSProvider,
					EnvVar:   envVar,
					Path:     tokPath,
					Status:   "saved",
				})
				fmt.Fprintf(out, "Saved ACME DNS-01 credential (%s) to %s (mode 0600)\n", envVar, tokPath)
			}
		}
	doneDNS01:
	} else {
		result.CredentialRefs = append(result.CredentialRefs, CredentialReference{
			Purpose: "acme_dns01",
			Status:  "not_required",
		})
	}

	return result, nil
}

// evaluateSetupResolutionGate enforces the structured resolver outcome as an
// admission gate before automated provisioning (OCL-R14-014).
func evaluateSetupResolutionGate(res SetupResolutionResult) (proceed bool, blocker string) {
	if res.Cancelled {
		return false, "setup_cancelled"
	}
	var reqMissing []string
	for _, m := range res.Missing {
		switch m {
		case "hostname", "dns_provider", "acme_email", "dns_token", "acme_dns01_credential":
			reqMissing = append(reqMissing, m)
		}
	}
	if len(reqMissing) > 0 {
		return false, "missing_required:" + strings.Join(reqMissing, ",")
	}
	return true, ""
}

// promptInteractiveSetup provides a thin guided first-run adapter over the
// existing setup planner and executor when `ocliv setup` is run interactively
// without --hostname (OCL-R3-UX-001). Non-interactive, --check, --dry-run, and
// --json invocations never enter this adapter.
func promptInteractiveSetup(in io.Reader, out io.Writer, d setup.Detection, prev setupState, edgeExplicit bool, currentEdge string) (hostname, edge string, ok bool) {
	br := bufio.NewReader(in)
	fmt.Fprintln(out, "\nOcliv Relay Setup")
	fmt.Fprintf(out, "  Detected network path: %s\n\n", d.Path)

	edge = currentEdge
	if !edgeExplicit {
		for {
			fmt.Fprintln(out, "What would you like to connect?")
			fmt.Fprintln(out, "  1. AI tools and MCP servers (recommends single-host HTTPS — no wildcard DNS needed)")
			fmt.Fprintln(out, "  2. Websites and web applications (wildcard HTTPS)")
			fmt.Fprintln(out, "  3. Both (wildcard HTTPS)")
			fmt.Fprint(out, "Choose [1-3] (default 3): ")
			line, err := br.ReadString('\n')
			trimmed := strings.TrimSpace(line)
			if err != nil && trimmed == "" {
				return "", edge, false
			}
			switch trimmed {
			case "1":
				edge = "single-host"
			case "2", "3", "":
				edge = DefaultEdgeMode()
			default:
				fmt.Fprintf(out, "Invalid selection %q; please enter 1, 2, or 3.\n", trimmed)
				continue
			}
			break
		}
	}

	defaultHost := strings.TrimSpace(prev.Hostname)
	if defaultHost != "" {
		fmt.Fprintf(out, "Public hostname for this relay [%s]: ", defaultHost)
	} else {
		fmt.Fprint(out, "Public hostname for this relay (e.g. relay.example.net or mybox.duckdns.org): ")
	}
	hline, err := br.ReadString('\n')
	if err != nil && len(strings.TrimSpace(hline)) == 0 {
		return "", edge, false
	}
	hostname = strings.TrimSpace(hline)
	if hostname == "" {
		hostname = defaultHost
	}
	if hostname == "" {
		return "", edge, false
	}
	fmt.Fprintf(out, "\nSelected: hostname=%s edge=%s\n\n", hostname, edge)
	return hostname, edge, true
}
