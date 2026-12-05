package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/agent"
	"github.com/B-A-M-N/ocliv/internal/apperr"
	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/identity"
	"github.com/B-A-M-N/ocliv/internal/lease"
)

// Authoritative service lifecycle states (Section 6).
const (
	ServiceStateConfigured = "CONFIGURED"
	ServiceStateDisabled   = "DISABLED"
	ServiceStateStarting   = "STARTING"
	ServiceStateServing    = "SERVING"
	ServiceStateStopping   = "STOPPING"
	ServiceStateOffline    = "OFFLINE"
	ServiceStateFaulted    = "FAULTED"
	ServiceStateUnknown    = "UNKNOWN"
	ServiceStateRevoked    = "REVOKED"
)

// Authoritative health verdicts (Section 10).
const (
	HealthReady    = "READY"
	HealthDegraded = "DEGRADED"
	HealthUnknown  = "UNKNOWN"
	HealthBlocked  = "BLOCKED"
	HealthFailed   = "FAILED"
)

type serviceStopResult struct {
	Name                       string `json:"name"`
	OperationID                string `json:"operation_id,omitempty"`
	Stopped                    bool   `json:"stopped"`
	RemoteDisabled             bool   `json:"remote_disabled"`
	RemoteDisableStatus        string `json:"remote_disable_status"` // CONFIRMED | UNCONFIRMED | NOT_APPLICABLE
	LocalStopped               bool   `json:"local_stopped"`
	DurableSettlementConfirmed bool   `json:"durable_settlement_confirmed"`
	State                      string `json:"state"`
	PublicationID              string `json:"publication_id,omitempty"`
	RetainedURL                string `json:"retained_url,omitempty"`
	Detail                     string `json:"detail,omitempty"`
}

// serviceOps isolates external interactions (systemd --user, relay mgmt, probes)
// so both production and hermetic unit/integration tests use the same logic.
type serviceOps struct {
	systemctl    func(args ...string) (string, error)
	loginctl     func(args ...string) (string, error)
	mgmtCall     func(relayURL string, k *identity.KeyPair, keyID, method, path string) (int, []byte, error)
	mgmtCallBody func(relayURL string, k *identity.KeyPair, keyID, method, path string, reqBody []byte) (int, []byte, error)
	probeLoc     func(target string, timeout time.Duration) error
	probePub     func(publicURL string, timeout time.Duration) (int, error)
	probeEdge    func(publicURL string, timeout time.Duration) (int, error)
	provision    func(rec config.ServiceRecord, ops serviceOps) error
}

func defaultServiceOps() serviceOps {
	return serviceOps{
		systemctl: func(args ...string) (string, error) {
			uargs := append([]string{"--user"}, args...)
			out, err := exec.Command("systemctl", uargs...).CombinedOutput()
			return strings.TrimSpace(string(out)), err
		},
		loginctl: func(args ...string) (string, error) {
			out, err := exec.Command("loginctl", args...).CombinedOutput()
			return strings.TrimSpace(string(out)), err
		},
		mgmtCall:     mgmtCall,
		mgmtCallBody: mgmtCallBody,
		probeLoc:     agent.ProbeLocal,
		provision:    provisionUserSupervisor,
		probeEdge: func(publicURL string, timeout time.Duration) (int, error) {
			c, err := mgmtHTTPClient(timeout)
			if err != nil {
				return 0, err
			}
			defer c.CloseIdleConnections()
			// Never follow cross-origin or unexpected redirects during edge proof.
			c.CheckRedirect = func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}
			u, err := url.Parse(strings.TrimSpace(publicURL))
			if err != nil || u.Scheme == "" || u.Host == "" {
				return 0, fmt.Errorf("invalid public URL %q", publicURL)
			}
			healthURL := u.Scheme + "://" + u.Host + "/_ocliv/healthz"
			req, err := http.NewRequest(http.MethodHead, healthURL, nil)
			if err != nil {
				return 0, err
			}
			resp, err := c.Do(req)
			if err != nil {
				return 0, err
			}
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && resp.Header.Get("X-Ocliv-Edge") != "ok" {
				return resp.StatusCode, fmt.Errorf("edge healthz returned 200 without X-Ocliv-Edge: ok header")
			}
			return resp.StatusCode, nil
		},
		probePub: func(publicURL string, timeout time.Duration) (int, error) {
			c, err := mgmtHTTPClient(timeout)
			if err != nil {
				return 0, err
			}
			defer c.CloseIdleConnections()
			req, err := http.NewRequest(http.MethodPost, publicURL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
			if err != nil {
				return 0, err
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			resp, err := c.Do(req)
			if err != nil {
				return 0, err
			}
			resp.Body.Close()
			return resp.StatusCode, nil
		},
	}
}

// requireUserContext refuses accidental root execution of user-scoped
// lifecycle commands (host, service, runtime, restart, stop, remove) so root
// never creates root-owned user-systemd state or modifies /root (P1-12).
func requireUserContext(cmdName string, allowRoot bool) error {
	if os.Geteuid() == 0 && !allowRoot {
		return fmt.Errorf("refusing to run user-level `ocliv %s` as root (run as your normal user, or pass --allow-root)", cmdName)
	}
	return nil
}

func cmdService(argv []string) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv service add|update|start|stop|disable|restart|status|list|remove ...")
		return apperr.ExitCLIValidation
	}
	if argv[0] != "run-publisher" && argv[0] != "run-backend" {
		if err := requireUserContext("service "+argv[0], false); err != nil {
			fmt.Fprintln(os.Stderr, "error: "+err.Error())
			return apperr.ExitCLIValidation
		}
	}
	ops := defaultServiceOps()
	switch argv[0] {
	case "add":
		return cmdServiceAdd(argv[1:], ops)
	case "update":
		return cmdServiceUpdate(argv[1:])
	case "start":
		return cmdServiceStart(argv[1:], ops)
	case "stop":
		return cmdServiceStop(argv[1:], ops)
	case "disable":
		return cmdServiceDisable(argv[1:], ops)
	case "restart":
		return cmdServiceRestart(argv[1:], ops)
	case "status":
		return cmdServiceStatus(argv[1:], ops)
	case "list":
		return cmdServiceList(argv[1:], ops)
	case "remove":
		return cmdServiceRemove(argv[1:], ops)
	case "pending":
		return cmdServicePending(argv[1:], ops)
	case "approve":
		return cmdServiceApprove(argv[1:], ops)
	case "reconcile":
		return cmdServiceReconcile(argv[1:], ops)
	case "run-publisher":
		return cmdServiceRunPublisher(argv[1:])
	case "run-backend":
		return cmdServiceRunBackend(argv[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown service command %q\n", argv[0])
		return apperr.ExitCLIValidation
	}
}

func openServicesForProfile(profile string) (*config.ServiceStore, error) {
	dir, err := config.DataDirForProfile(profile)
	if err != nil {
		return nil, err
	}
	return config.OpenServiceStore(dir), nil
}

func openServices() (*config.ServiceStore, error) {
	return openServicesForProfile(config.ActiveProfile())
}

func cmdServiceAdd(argv []string, ops serviceOps) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv service add NAME [--type mcp|http] (--attach URL | --local URL | --manage --local URL --exec BIN | --stdio -- CMD...) [--auth MODE] [--relay URL]")
		return apperr.ExitCLIValidation
	}
	name := argv[0]
	if err := config.ValidateServiceName(name); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitCLIValidation
	}
	var svcType, localURL, auth, relayURL, unit, execBin, workDir, envFile string
	var manage, stdio bool
	var stdioCmd, execArgs []string
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--":
			if manage {
				execArgs = argv[i+1:]
			} else {
				stdioCmd = argv[i+1:]
			}
			i = len(argv)
		case a == "--stdio":
			stdio = true
		case a == "--manage":
			manage = true
		case a == "--type" || strings.HasPrefix(a, "--type="):
			v, ok := mcpFlagValue(argv, &i, "type")
			if !ok {
				return apperr.ExitCLIValidation
			}
			svcType = v
		case a == "--local" || strings.HasPrefix(a, "--local="):
			v, ok := mcpFlagValue(argv, &i, "local")
			if !ok {
				return apperr.ExitCLIValidation
			}
			localURL = v
		case a == "--attach" || strings.HasPrefix(a, "--attach="):
			v, ok := mcpFlagValue(argv, &i, "attach")
			if !ok {
				return apperr.ExitCLIValidation
			}
			localURL = v
		case a == "--exec" || strings.HasPrefix(a, "--exec="):
			v, ok := mcpFlagValue(argv, &i, "exec")
			if !ok {
				return apperr.ExitCLIValidation
			}
			execBin = v
		case a == "--workdir" || strings.HasPrefix(a, "--workdir="):
			v, ok := mcpFlagValue(argv, &i, "workdir")
			if !ok {
				return apperr.ExitCLIValidation
			}
			workDir = v
		case a == "--env-file" || strings.HasPrefix(a, "--env-file="):
			v, ok := mcpFlagValue(argv, &i, "env-file")
			if !ok {
				return apperr.ExitCLIValidation
			}
			envFile = v
		case a == "--auth" || strings.HasPrefix(a, "--auth="):
			v, ok := mcpFlagValue(argv, &i, "auth")
			if !ok {
				return apperr.ExitCLIValidation
			}
			auth = v
		case a == "--relay" || strings.HasPrefix(a, "--relay="):
			v, ok := mcpFlagValue(argv, &i, "relay")
			if !ok {
				return apperr.ExitCLIValidation
			}
			relayURL = v
		case a == "--unit" || strings.HasPrefix(a, "--unit="):
			v, ok := mcpFlagValue(argv, &i, "unit")
			if !ok {
				return apperr.ExitCLIValidation
			}
			unit = v
		default:
			fmt.Fprintf(os.Stderr, "unknown flag %q\n", a)
			return apperr.ExitCLIValidation
		}
	}
	if svcType == "" {
		svcType = "mcp"
	}
	if svcType != "mcp" && svcType != "http" {
		fmt.Fprintf(os.Stderr, "invalid --type %q (want mcp or http)\n", svcType)
		return apperr.ExitCLIValidation
	}
	backendMode := config.BackendAttached
	if manage {
		backendMode = config.BackendManaged
		if execBin == "" {
			fmt.Fprintln(os.Stderr, "--manage requires --exec BIN")
			return apperr.ExitCLIValidation
		}
		if localURL == "" {
			fmt.Fprintln(os.Stderr, "--manage requires --local URL")
			return apperr.ExitCLIValidation
		}
	}
	if stdio {
		if svcType != "mcp" || len(stdioCmd) == 0 {
			fmt.Fprintln(os.Stderr, "--stdio requires --type mcp and -- COMMAND [ARGS...]")
			return apperr.ExitCLIValidation
		}
		if auth == "" {
			auth = "ocliv-managed"
		}
		if auth != "ocliv-managed" {
			fmt.Fprintln(os.Stderr, "--stdio requires --auth ocliv-managed")
			return apperr.ExitCLIValidation
		}
	} else {
		if localURL == "" {
			fmt.Fprintln(os.Stderr, "--attach/--local URL or --stdio is required")
			return apperr.ExitCLIValidation
		}
		if err := config.ValidateServiceLocalURL(localURL); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return apperr.ExitCLIValidation
		}
	}
	if svcType == "mcp" {
		if auth == "" {
			auth = "ocliv-managed"
		}
		if auth != "ocliv-managed" && auth != "upstream-oauth" {
			fmt.Fprintf(os.Stderr, "invalid MCP --auth %q (want ocliv-managed or upstream-oauth)\n", auth)
			return apperr.ExitCLIValidation
		}
	} else {
		if auth == "" {
			auth = "protected"
		}
		if auth != "protected" && auth != "public" {
			fmt.Fprintf(os.Stderr, "invalid HTTP --auth %q (want protected or public)\n", auth)
			return apperr.ExitCLIValidation
		}
	}
	prof := config.ActiveProfile()
	rec, backendStatus, code, err := registerHostedService(serviceAddRequest{
		Name:           name,
		Type:           svcType,
		BackendMode:    backendMode,
		BackendExec:    execBin,
		BackendArgs:    execArgs,
		BackendWorkDir: workDir,
		BackendEnvFile: envFile,
		LocalURL:       localURL,
		StdioCmd:       stdioCmd,
		Auth:           auth,
		RelayURL:       relayURL,
		Profile:        prof,
		Unit:           unit,
	}, ops)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return code
	}
	fmt.Printf("Service %s configured (profile=%s, mode=%s).\n", rec.Name, rec.Profile, rec.BackendMode)
	fmt.Printf("Backend: %s\n", backendStatus)
	fmt.Printf("Publisher: not installed\n")
	fmt.Printf("Public URL: not yet allocated\n")
	fmt.Printf("Next: ocliv service start %s\n", rec.Name)
	return apperr.ExitOK
}

type serviceAddRequest struct {
	Name           string
	Type           string
	BackendMode    string
	BackendExec    string
	BackendArgs    []string
	BackendWorkDir string
	BackendEnvFile string
	LocalURL       string
	StdioCmd       []string
	Auth           string
	RelayURL       string
	Profile        string
	Unit           string
}

// validateServiceAddRequest enforces all core hosted-service invariants in one
// pure function below the CLI parser so both `ocliv service add` and
// `ocliv host` reject invalid combinations before writing any state.
func validateServiceAddRequest(req *serviceAddRequest) error {
	if req.BackendMode == config.BackendManaged {
		normExec, normWD, normEnv, nerr := normalizeManagedBackendConfig(req.BackendExec, req.BackendWorkDir, req.BackendEnvFile)
		if nerr != nil {
			return nerr
		}
		req.BackendExec = normExec
		req.BackendWorkDir = normWD
		req.BackendEnvFile = normEnv
	}
	if len(req.StdioCmd) > 0 && req.StdioCmd[0] != "" && !filepath.IsAbs(req.StdioCmd[0]) {
		if resolved, rerr := exec.LookPath(req.StdioCmd[0]); rerr == nil {
			if abs, aerr := filepath.Abs(resolved); aerr == nil {
				req.StdioCmd[0] = abs
			} else {
				req.StdioCmd[0] = resolved
			}
		}
	}
	if err := config.ValidateServiceName(req.Name); err != nil {
		return err
	}
	if req.Type == "" {
		req.Type = "mcp"
	}
	if req.Type != "mcp" && req.Type != "http" {
		return fmt.Errorf("invalid --type %q (want mcp or http)", req.Type)
	}
	if req.BackendMode == "" {
		req.BackendMode = config.BackendAttached
	}
	if req.BackendMode != config.BackendAttached && req.BackendMode != config.BackendManaged {
		return fmt.Errorf("invalid backend mode %q", req.BackendMode)
	}
	hasStdio := len(req.StdioCmd) > 0
	if hasStdio && req.BackendMode == config.BackendManaged {
		return fmt.Errorf("--stdio and --manage cannot be combined")
	}
	if hasStdio && req.LocalURL != "" {
		return fmt.Errorf("--stdio and --local/--attach cannot be combined")
	}
	if req.BackendMode == config.BackendManaged {
		if strings.TrimSpace(req.BackendExec) == "" {
			return fmt.Errorf("--manage requires --exec BIN")
		}
		if strings.TrimSpace(req.LocalURL) == "" {
			return fmt.Errorf("--manage requires --local URL")
		}
	}
	if hasStdio {
		if req.Type != "mcp" {
			return fmt.Errorf("--stdio requires --type mcp")
		}
		if req.Auth == "" {
			req.Auth = "ocliv-managed"
		}
		if req.Auth != "ocliv-managed" {
			return fmt.Errorf("--stdio requires --auth ocliv-managed")
		}
	} else {
		if strings.TrimSpace(req.LocalURL) == "" {
			return fmt.Errorf("--attach/--local URL or --stdio is required")
		}
		if err := config.ValidateServiceLocalURL(req.LocalURL); err != nil {
			return err
		}
	}
	if req.Type == "mcp" {
		if req.Auth == "" {
			req.Auth = "ocliv-managed"
		}
		if req.Auth != "ocliv-managed" && req.Auth != "upstream-oauth" {
			return fmt.Errorf("invalid MCP --auth %q (want ocliv-managed or upstream-oauth)", req.Auth)
		}
	} else {
		if err := lease.ValidateLabel(canonicalHTTPLabel(req.Name)); err != nil {
			return fmt.Errorf("HTTP service name %q is not a valid DNS wire label (use lowercase letters, digits, hyphens; no underscores): %w", req.Name, err)
		}
		if req.Auth == "" {
			req.Auth = "protected"
		}
		if req.Auth != "protected" && req.Auth != "public" {
			return fmt.Errorf("invalid HTTP --auth %q (want protected or public)", req.Auth)
		}
	}
	if req.RelayURL != "" {
		if _, err := validateRelayTarget(req.RelayURL); err != nil {
			return err
		}
	}
	return nil
}

// registerHostedService validates and commits a new hosted service record
// without writing to stdout, so callers (including `--json` commands) control
// all presentation cleanly.
func registerHostedService(req serviceAddRequest, ops serviceOps) (config.ServiceRecord, string, int, error) {
	if err := validateServiceAddRequest(&req); err != nil {
		return config.ServiceRecord{}, "", apperr.ExitCLIValidation, err
	}
	prof := req.Profile
	if prof == "" {
		prof = config.ActiveProfile()
	}
	relayURL := req.RelayURL
	if relayURL == "" {
		relayURL = agentRelayURLForProfile(prof)
	}
	store, err := openServicesForProfile(prof)
	if err != nil {
		return config.ServiceRecord{}, "", apperr.ExitInternal, err
	}
	wireLabel := canonicalHTTPLabel(req.Name)
	inst, ierr := serviceInstanceID(prof, req.Name)
	if ierr != nil {
		return config.ServiceRecord{}, "", apperr.ExitCLIValidation, ierr
	}
	unit := req.Unit
	if unit == "" {
		unit = "ocliv-publisher@" + inst + ".service"
	}
	backendUnit := ""
	if req.BackendMode == config.BackendManaged {
		backendUnit = "ocliv-backend@" + inst + ".service"
	}
	ownerKeyID := ""
	if _, kid, kerr := loadKeyForProfile(prof); kerr == nil {
		ownerKeyID = kid
	}
	svcID, idErr := config.NewServiceID()
	if idErr != nil {
		return config.ServiceRecord{}, "", apperr.ExitInternal, idErr
	}
	rec := config.ServiceRecord{
		Name:           req.Name,
		Type:           req.Type,
		BackendMode:    req.BackendMode,
		BackendExec:    req.BackendExec,
		BackendArgs:    req.BackendArgs,
		BackendWorkDir: req.BackendWorkDir,
		BackendEnvFile: req.BackendEnvFile,
		LocalURL:       req.LocalURL,
		StdioCmd:       req.StdioCmd,
		Auth:           req.Auth,
		RelayURL:       relayURL,
		Profile:        prof,
		Identity: &config.HostedServiceIdentity{
			SchemaVersion: config.CurrentIdentitySchemaVersion,
			ServiceID:     svcID,
			Name:          req.Name,
			WireLabel:     wireLabel,
			OwnerKeyID:    ownerKeyID,
			RelayID:       relayAuthority(relayURL),
		},
		DesiredState:     config.DesiredConfigured,
		ConfigGeneration: 1,
		SystemdUnit:      unit,
		BackendUnit:      backendUnit,
	}
	rec, err = store.CreateAtomic(rec)
	if err != nil {
		if errors.Is(err, config.ErrServiceAlreadyExists) || errors.Is(err, config.ErrServiceLabelCollision) {
			return config.ServiceRecord{}, "", apperr.ExitCLIValidation, err
		}
		return config.ServiceRecord{}, "", apperr.ExitInternal, err
	}
	backendStatus := "not running"
	if target, _, err := localTargetFromURL(rec.LocalURL); err == nil {
		if ops.probeLoc != nil && ops.probeLoc(target, 500*time.Millisecond) == nil {
			backendStatus = "reachable"
		}
	} else if len(rec.StdioCmd) > 0 {
		backendStatus = "stdio configured"
	}
	return rec, backendStatus, apperr.ExitOK, nil
}

func relayAuthority(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return strings.TrimSpace(rawURL)
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func verifyServiceIdentityOwnership(rec config.ServiceRecord, keyID, relayURL string) error {
	if rec.Identity == nil {
		return nil
	}
	if rec.Identity.OwnerKeyID != "" && keyID != "" && rec.Identity.OwnerKeyID != keyID {
		return fmt.Errorf("ownership mismatch for service %q: registered owner key %s != current key %s (cross-key transfer requires explicit migration)", rec.Name, rec.Identity.OwnerKeyID, keyID)
	}
	wantRelay := relayAuthority(relayURL)
	if rec.Identity.RelayID != "" && wantRelay != "" && rec.Identity.RelayID != wantRelay {
		return fmt.Errorf("relay authority mismatch for service %q: registered relay %s != %s", rec.Name, rec.Identity.RelayID, wantRelay)
	}
	return nil
}

func cmdServiceUpdate(argv []string) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv service update NAME [--local URL] [--exec BIN] [--relay URL]")
		return apperr.ExitCLIValidation
	}
	name := argv[0]
	store, err := openServices()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	rec, ok, err := store.Get(name)
	if err != nil || !ok {
		fmt.Fprintf(os.Stderr, "unknown service %q\n", name)
		return apperr.ExitCLIValidation
	}
	var newLocal, newRelay, newExec, newWorkDir, newEnvFile string
	var newExecArgs []string
	hasExecArgs := false
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--":
			newExecArgs = argv[i+1:]
			hasExecArgs = true
			i = len(argv)
		case a == "--local" || strings.HasPrefix(a, "--local="):
			v, ok := mcpFlagValue(argv, &i, "local")
			if !ok {
				return apperr.ExitCLIValidation
			}
			if err := config.ValidateServiceLocalURL(v); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return apperr.ExitCLIValidation
			}
			newLocal = v
		case a == "--exec" || strings.HasPrefix(a, "--exec="):
			v, ok := mcpFlagValue(argv, &i, "exec")
			if !ok {
				return apperr.ExitCLIValidation
			}
			newExec = v
		case a == "--workdir" || strings.HasPrefix(a, "--workdir="):
			v, ok := mcpFlagValue(argv, &i, "workdir")
			if !ok {
				return apperr.ExitCLIValidation
			}
			newWorkDir = v
		case a == "--env-file" || strings.HasPrefix(a, "--env-file="):
			v, ok := mcpFlagValue(argv, &i, "env-file")
			if !ok {
				return apperr.ExitCLIValidation
			}
			newEnvFile = v
		case a == "--auth" || strings.HasPrefix(a, "--auth="):
			v, ok := mcpFlagValue(argv, &i, "auth")
			if !ok {
				return apperr.ExitCLIValidation
			}
			if v != rec.Auth {
				fmt.Fprintf(os.Stderr, "cannot change authentication profile of %q from %q to %q in place; explicit migration or a new publication is required\n", name, rec.Auth, v)
				return apperr.ExitCLIValidation
			}
		case a == "--relay" || strings.HasPrefix(a, "--relay="):
			v, ok := mcpFlagValue(argv, &i, "relay")
			if !ok {
				return apperr.ExitCLIValidation
			}
			if _, err := validateRelayTarget(v); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return apperr.ExitCLIValidation
			}
			newRelay = v
		default:
			fmt.Fprintf(os.Stderr, "unknown flag %q\n", a)
			return apperr.ExitCLIValidation
		}
	}
	prof := rec.Profile
	if prof == "" {
		prof = "default"
	}
	if _, kid, kerr := loadKeyForProfile(prof); kerr == nil {
		checkRelay := rec.RelayURL
		if newRelay != "" {
			checkRelay = newRelay
		}
		if err := verifyServiceIdentityOwnership(rec, kid, checkRelay); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return apperr.ExitAuth
		}
	}
	if newExec != "" || newWorkDir != "" || newEnvFile != "" {
		normExec, normWD, normEnv, nerr := normalizeManagedBackendConfig(newExec, newWorkDir, newEnvFile)
		if nerr != nil {
			fmt.Fprintln(os.Stderr, nerr)
			return apperr.ExitCLIValidation
		}
		newExec, newWorkDir, newEnvFile = normExec, normWD, normEnv
	}
	var updated config.ServiceRecord
	err = withServiceOperationLock(prof, name, func() error {
		var err error
		updated, err = store.UpdateCAS(name, rec.Revision, func(r *config.ServiceRecord) error {
			targetChanged := false
			if newLocal != "" && newLocal != r.LocalURL {
				r.LocalURL = newLocal
				targetChanged = true
			}
			if newExec != "" && newExec != r.BackendExec {
				r.BackendExec = newExec
				targetChanged = true
			}
			if newWorkDir != "" && newWorkDir != r.BackendWorkDir {
				r.BackendWorkDir = newWorkDir
				targetChanged = true
			}
			if newEnvFile != "" && newEnvFile != r.BackendEnvFile {
				r.BackendEnvFile = newEnvFile
				targetChanged = true
			}
			if hasExecArgs {
				r.BackendArgs = newExecArgs
				targetChanged = true
			}
			if newRelay != "" && newRelay != r.RelayURL {
				r.RelayURL = newRelay
				targetChanged = true
			}
			if targetChanged {
				if r.ConfigGeneration <= 0 {
					r.ConfigGeneration = 1
				}
				r.ConfigGeneration++
			}
			return nil
		})
		return err
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	fmt.Printf("✓ updated service %s (local=%s; permanent identity unchanged)\n", updated.Name, updated.LocalURL)
	return apperr.ExitOK
}

func checkStartupGenerationCurrent(store *config.ServiceStore, name string, wantGen int64) (config.ServiceRecord, error) {
	fresh, ok, err := store.Get(name)
	if err != nil {
		return config.ServiceRecord{}, err
	}
	if !ok {
		return config.ServiceRecord{}, fmt.Errorf("service %q was removed during startup", name)
	}
	if fresh.DesiredState == config.DesiredDisabled {
		return fresh, fmt.Errorf("concurrent disable committed during startup for %q", name)
	}
	if fresh.StartupGeneration != wantGen {
		return fresh, fmt.Errorf("startup generation superseded for %q (%d != %d)", name, fresh.StartupGeneration, wantGen)
	}
	return fresh, nil
}

type serviceStartRequest struct {
	Name               string
	Foreground         bool
	WaitReady          bool
	RequirePersistence bool
}

type serviceStartOutcome struct {
	OperationID            string
	Record                 config.ServiceRecord
	Status                 ServiceStatusReport
	Persistence            PersistenceVerification
	ConfigurationApplied   bool
	CurrentRuntimeVerified bool
	PendingVerification    bool
}

// startHostedService is an adapter over the canonical cross-process operation
// coordinator (executeCoordinatedStart) without writing to stdout, so callers
// (`ocliv service start` vs `ocliv host --json` vs Control Center) own
// presentation strictly (OCL-R10-002, OCL-R10-008).
func startHostedService(req serviceStartRequest, ops serviceOps) (serviceStartOutcome, int, error) {
	var out serviceStartOutcome
	name := req.Name
	store, err := openServices()
	if err != nil {
		return out, apperr.ExitInternal, err
	}
	rec, ok, err := store.Get(name)
	if err != nil || !ok {
		return out, apperr.ExitCLIValidation, fmt.Errorf("unknown service %q", name)
	}
	out.Record = rec
	// Bind credentials strictly to the profile the service was created with.
	prof := rec.Profile
	if prof == "" {
		prof = "default"
	}
	k, keyID, err := loadKeyForProfile(prof)
	if err != nil {
		return out, apperr.ExitAuth, fmt.Errorf("not enrolled in profile %q: run `ocliv login` first", prof)
	}
	relayURL := rec.RelayURL
	if relayURL == "" {
		relayURL = agentRelayURLForProfile(prof)
	}
	if _, rerr := validateRelayTarget(relayURL); rerr != nil {
		return out, apperr.ExitCLIValidation, fmt.Errorf("service start: %w", rerr)
	}
	if oerr := verifyServiceIdentityOwnership(rec, keyID, relayURL); oerr != nil {
		return out, apperr.ExitAuth, fmt.Errorf("service start: %w", oerr)
	}

	if req.Foreground {
		if err := validateIdentitySchemaVersion(rec); err != nil {
			return out, apperr.ExitAuth, fmt.Errorf("service start: %w", err)
		}
		if identityNeedsBinding(rec) {
			migrated, merr := migrateLegacyServiceIdentity(store, rec, k, keyID, relayURL, ops)
			if merr != nil {
				return out, apperr.ExitAuth, fmt.Errorf("service start: %w", merr)
			}
			rec = migrated
		}
		if rec.PublicationID != "" {
			st, body, callErr := ops.mgmtCall(relayURL, k, keyID, http.MethodPost, "/v1/agent/mcp-routes/"+rec.PublicationID+"/enable")
			if callErr != nil {
				return out, apperr.ExitRelayTLS, fmt.Errorf("service start: relay enable failed: %w", callErr)
			}
			if st != http.StatusOK && st != http.StatusNotFound {
				return out, apperr.ExitAuth, fmt.Errorf("service start: relay enable returned %d: %s", st, strings.TrimSpace(string(body)))
			}
		}
		if _, err := store.UpdateCAS(rec.Name, rec.Revision, func(r *config.ServiceRecord) error {
			r.DesiredState = config.DesiredEnabled
			r.StartupGeneration++
			r.LastRecoveryAction = ""
			return nil
		}); err != nil {
			return out, apperr.ExitInternal, err
		}
		return out, startServiceForeground(rec), nil
	}

	return executeCoordinatedStart(store, req, k, keyID, relayURL, ops)
}

func cmdServiceStart(argv []string, ops serviceOps) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv service start NAME [--foreground] [--wait-ready] [--require-persistence]")
		return apperr.ExitCLIValidation
	}
	req := serviceStartRequest{Name: argv[0]}
	for _, a := range argv[1:] {
		switch a {
		case "--foreground":
			req.Foreground = true
		case "--wait-ready":
			req.WaitReady = true
		case "--require-persistence":
			req.RequirePersistence = true
		default:
			fmt.Fprintf(os.Stderr, "unknown flag %q\n", a)
			return apperr.ExitCLIValidation
		}
	}
	out, code, err := startHostedService(req, ops)
	if err != nil {
		if out.Status.State != "" {
			fmt.Printf("✓ service %s state=%s health=%s", req.Name, out.Status.State, out.Status.Health)
			if out.Status.PublicURL != "" {
				fmt.Printf(" url=%s", out.Status.PublicURL)
			}
			fmt.Println()
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		return code
	}
	if !req.Foreground {
		fmt.Printf("✓ service %s state=%s health=%s", req.Name, out.Status.State, out.Status.Health)
		if out.Status.PublicURL != "" {
			fmt.Printf(" url=%s", out.Status.PublicURL)
		}
		fmt.Println()
	}
	return code
}

func cmdServiceReconcile(argv []string, ops serviceOps) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv service reconcile NAME [--json] [--repair-backend [--restart-backend --expect-revision=N]]")
		return apperr.ExitCLIValidation
	}
	name := argv[0]
	for _, option := range argv[1:] {
		if option == "--repair-backend" {
			return cmdServiceBackendRepair(name, argv[1:], ops)
		}
	}
	jsonOut := false
	for _, a := range argv[1:] {
		if a == "--json" {
			jsonOut = true
		} else {
			fmt.Fprintf(os.Stderr, "unknown flag %q\n", a)
			return apperr.ExitCLIValidation
		}
	}
	store, err := openServices()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	rec, ok, err := store.Get(name)
	if err != nil || !ok {
		fmt.Fprintf(os.Stderr, "unknown service %q\n", name)
		return apperr.ExitCLIValidation
	}
	k, keyID, err := loadKeyForProfile(rec.Profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "not enrolled in profile %q: run `ocliv login` first\n", rec.Profile)
		return apperr.ExitAuth
	}
	rep, rerr := reconcileServiceOnce(store, name, k, keyID, ops, time.Now())
	if jsonOut {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("service=%s state=%s health=%s\n", rep.Name, rep.State, rep.Health)
	}
	if rerr != nil {
		fmt.Fprintln(os.Stderr, rerr)
		return apperr.ExitInternal
	}
	return apperr.ExitOK
}

func cmdServiceStop(argv []string, ops serviceOps) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv service stop NAME [--json]")
		return apperr.ExitCLIValidation
	}
	name := argv[0]
	jsonOut := false
	for _, a := range argv[1:] {
		if a == "--json" {
			jsonOut = true
		} else {
			fmt.Fprintf(os.Stderr, "unknown flag %q\n", a)
			return apperr.ExitCLIValidation
		}
	}
	store, err := openServices()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	rec, ok, err := store.Get(name)
	if err != nil || !ok {
		fmt.Fprintf(os.Stderr, "unknown service %q\n", name)
		return apperr.ExitCLIValidation
	}
	k, keyID, err := loadKeyForProfile(rec.Profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "not enrolled in profile %q: run `ocliv login` first\n", rec.Profile)
		return apperr.ExitAuth
	}
	res := stopServiceAuthoritatively(store, rec, k, keyID, ops)
	if jsonOut {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
	} else if res.Stopped {
		fmt.Printf("✓ service %s stopped (state=%s, retained_url=%s)\n", res.Name, res.State, res.RetainedURL)
	} else {
		fmt.Fprintf(os.Stderr, "service %s stop unconfirmed (state=%s): %s\n", res.Name, res.State, res.Detail)
	}
	if !res.Stopped {
		return apperr.ExitInternal
	}
	return apperr.ExitOK
}

// cmdServiceDisable is the emergency remote-first disable path that revokes
// public forwarding without depending on a functioning local supervisor.
func cmdServiceDisable(argv []string, ops serviceOps) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv service disable NAME [--json]")
		return apperr.ExitCLIValidation
	}
	name := argv[0]
	jsonOut := false
	for _, a := range argv[1:] {
		if a == "--json" {
			jsonOut = true
		} else {
			fmt.Fprintf(os.Stderr, "unknown flag %q\n", a)
			return apperr.ExitCLIValidation
		}
	}
	store, err := openServices()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	rec, ok, err := store.Get(name)
	if err != nil || !ok {
		fmt.Fprintf(os.Stderr, "unknown service %q\n", name)
		return apperr.ExitCLIValidation
	}
	k, keyID, err := loadKeyForProfile(rec.Profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "not enrolled in profile %q: run `ocliv login` first\n", rec.Profile)
		return apperr.ExitAuth
	}
	res := stopServiceAuthoritatively(store, rec, k, keyID, ops)
	if jsonOut {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("service=%s remote_disable_status=%s local_stopped=%v state=%s detail=%s\n", res.Name, res.RemoteDisableStatus, res.LocalStopped, res.State, res.Detail)
	}
	if rec.Type == "http" && res.RemoteDisableStatus == "NEVER_PUBLISHED" {
		if !res.LocalStopped {
			return apperr.ExitInternal
		}
		return apperr.ExitOK
	}
	if !res.RemoteDisabled {
		return apperr.ExitRelayTLS
	}
	return apperr.ExitOK
}

// restartHostedService performs a non-destructive rebind/restart: it keeps
// DesiredState enabled and preserves ServiceID, HTTP hostname/visitor sessions,
// and MCP PublicationID/PublicURL without invoking the destructive stop/revoke path.
func restartHostedService(name string, ops serviceOps) (serviceStartOutcome, int, error) {
	return restartHostedServiceInProfile(config.ActiveProfile(), name, ops)
}

func restartHostedServiceInProfile(profile, name string, ops serviceOps) (serviceStartOutcome, int, error) {
	var out serviceStartOutcome
	store, err := openServicesForProfile(profile)
	if err != nil {
		return out, apperr.ExitInternal, err
	}
	rec, ok, err := store.Get(name)
	if err != nil || !ok {
		return out, apperr.ExitCLIValidation, fmt.Errorf("unknown service %q", name)
	}
	if rec.DesiredState != config.DesiredEnabled {
		return startHostedService(serviceStartRequest{Name: name, WaitReady: true}, ops)
	}
	prof := rec.Profile
	if prof == "" {
		prof = "default"
	}
	k, keyID, err := loadKeyForProfile(prof)
	if err != nil {
		return out, apperr.ExitAuth, fmt.Errorf("not enrolled in profile %q: run `ocliv login` first", prof)
	}
	relayURL := rec.RelayURL
	if relayURL == "" {
		relayURL = agentRelayURLForProfile(prof)
	}
	if err := validateIdentitySchemaVersion(rec); err != nil {
		return out, apperr.ExitAuth, err
	}
	if err := verifyServiceIdentityOwnership(rec, keyID, relayURL); err != nil {
		return out, apperr.ExitAuth, err
	}
	if identityNeedsBinding(rec) {
		migrated, merr := migrateLegacyServiceIdentity(store, rec, k, keyID, relayURL, ops)
		if merr != nil {
			return out, apperr.ExitAuth, merr
		}
		rec = migrated
	}

	return executeCoordinatedRestart(store, rec, k, keyID, relayURL, ops)
}

func cmdServiceRestart(argv []string, ops serviceOps) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv service restart NAME")
		return apperr.ExitCLIValidation
	}
	out, code, err := restartHostedService(argv[0], ops)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return code
	}
	if out.PendingVerification {
		fmt.Printf("✓ restarted service %s state=%s health=%s config=pending-verification", argv[0], out.Status.State, out.Status.Health)
	} else {
		fmt.Printf("✓ restarted service %s state=%s health=%s", argv[0], out.Status.State, out.Status.Health)
	}
	if out.Status.PublicURL != "" {
		fmt.Printf(" url=%s", out.Status.PublicURL)
	}
	fmt.Println()
	return apperr.ExitOK
}

// cmdServiceLogs streams or prints systemd user journal logs for a hosted service.
func cmdServiceLogs(argv []string) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv logs NAME [-f|--follow] [--lines N] [--backend]")
		return apperr.ExitCLIValidation
	}
	name := argv[0]
	follow := false
	backend := false
	lines := "100"
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "-f" || a == "--follow":
			follow = true
		case a == "--backend":
			backend = true
		case a == "--lines" || strings.HasPrefix(a, "--lines="):
			v, ok := mcpFlagValue(argv, &i, "lines")
			if !ok {
				return apperr.ExitCLIValidation
			}
			if _, err := strconv.Atoi(v); err != nil {
				fmt.Fprintf(os.Stderr, "invalid --lines %q\n", v)
				return apperr.ExitCLIValidation
			}
			lines = v
		default:
			fmt.Fprintf(os.Stderr, "unknown logs flag %q\n", a)
			return apperr.ExitCLIValidation
		}
	}
	store, err := openServices()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	rec, ok, err := store.Get(name)
	if err != nil || !ok {
		fmt.Fprintf(os.Stderr, "unknown service %q\n", name)
		return apperr.ExitCLIValidation
	}
	unit := rec.SystemdUnit
	if backend {
		if rec.BackendUnit == "" {
			fmt.Fprintf(os.Stderr, "service %q does not have a managed backend unit\n", name)
			return apperr.ExitCLIValidation
		}
		unit = rec.BackendUnit
	}
	jargs := []string{"--user", "-u", unit, "-n", lines, "--no-pager"}
	if follow {
		jargs = append(jargs, "-f")
	}
	cmd := exec.Command("journalctl", jargs...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "journalctl failed: %v\n", err)
		return apperr.ExitInternal
	}
	return apperr.ExitOK
}

func cmdServiceStatus(argv []string, ops serviceOps) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv service status NAME [--json] [--strict-health]")
		return apperr.ExitCLIValidation
	}
	name := argv[0]
	jsonOut := false
	strictHealth := false
	for _, a := range argv[1:] {
		if a == "--json" {
			jsonOut = true
		} else if a == "--strict-health" {
			strictHealth = true
		} else {
			fmt.Fprintf(os.Stderr, "unknown flag %q\n", a)
			return apperr.ExitCLIValidation
		}
	}
	store, err := openServices()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	rec, ok, err := store.Get(name)
	if err != nil || !ok {
		fmt.Fprintf(os.Stderr, "unknown service %q\n", name)
		return apperr.ExitCLIValidation
	}
	k, keyID, err := loadKeyForProfile(rec.Profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "not enrolled in profile %q: run `ocliv login` first\n", rec.Profile)
		return apperr.ExitAuth
	}
	rep := inspectServiceStatus(rec, k, keyID, ops)
	if jsonOut {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("service: %s (%s, profile=%s, mode=%s)\n", rep.Name, rep.Type, rep.Profile, rep.BackendMode)
		fmt.Printf("  desired: %s | state: %s | health: %s\n", rep.DesiredState, rep.State, rep.Health)
		fmt.Printf("  process: %s | relay: %s\n", rep.ProcessState, rep.RelayState)
		if rep.PublicURL != "" {
			fmt.Printf("  url:     %s (id=%s)\n", rep.PublicURL, rep.PublicationID)
		}
		fmt.Printf("  backend: %v (%s)\n", rep.BackendAvailable, rep.BackendDetail)
		fmt.Printf("  ingress: transport=%v verified=%v (%s)\n", rep.PublicTransport, rep.PublicVerified, rep.IngressDetail)
		if rep.LastFailure != "" {
			fmt.Printf("  failure: %s\n", rep.LastFailure)
		}
	}
	switch rep.Health {
	case HealthReady:
		return apperr.ExitOK
	case HealthUnknown:
		return apperr.ExitRelayTLS
	case HealthBlocked, HealthFailed:
		if !rep.BackendAvailable && rep.DesiredState == config.DesiredEnabled {
			return apperr.ExitLocalTarget
		}
		return apperr.ExitInternal
	case HealthDegraded:
		if strictHealth {
			return apperr.ExitInternal
		}
		return apperr.ExitOK
	default:
		if strictHealth {
			return apperr.ExitInternal
		}
		return apperr.ExitOK
	}
}

func cmdServiceList(argv []string, ops serviceOps) int {
	jsonOut := false
	for _, a := range argv {
		if a == "--json" {
			jsonOut = true
		}
	}
	store, err := openServices()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	reportRemovalTombstoneRecovery(config.ActiveProfile(), store)
	recs, err := store.List()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	if jsonOut {
		b, _ := json.MarshalIndent(recs, "", "  ")
		fmt.Println(string(b))
		return apperr.ExitOK
	}
	if len(recs) == 0 {
		fmt.Println("no configured services")
		return apperr.ExitOK
	}
	fmt.Printf("%-18s %-5s %-15s %-11s %-10s %s\n", "NAME", "TYPE", "AUTH", "DESIRED", "PROFILE", "PUBLIC URL")
	for _, r := range recs {
		prof := r.Profile
		if prof == "" {
			prof = "default"
		}
		fmt.Printf("%-18s %-5s %-15s %-11s %-10s %s\n", r.Name, r.Type, r.Auth, r.DesiredState, prof, r.PublicURL)
	}
	return apperr.ExitOK
}

func cmdServiceRemove(argv []string, ops serviceOps) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv remove NAME [--yes | --confirm NAME] [--forget-local]")
		return apperr.ExitCLIValidation
	}
	name := argv[0]
	var confirm string
	var forgetLocal, yes bool
	for i := 1; i < len(argv); i++ {
		if argv[i] == "--confirm" || strings.HasPrefix(argv[i], "--confirm=") {
			v, ok := mcpFlagValue(argv, &i, "confirm")
			if !ok {
				return apperr.ExitCLIValidation
			}
			confirm = v
		} else if argv[i] == "--yes" || argv[i] == "-y" {
			yes = true
		} else if argv[i] == "--forget-local" {
			forgetLocal = true
		} else {
			fmt.Fprintf(os.Stderr, "unknown flag %q\n", argv[i])
			return apperr.ExitCLIValidation
		}
	}
	if !yes && confirm != name {
		if fi, err := os.Stdin.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
			fmt.Fprintf(os.Stderr, "Permanently remove service %q and revoke its public route? [y/N] ", name)
			var answer string
			_, _ = fmt.Fscanln(os.Stdin, &answer)
			answer = strings.ToLower(strings.TrimSpace(answer))
			if answer != "y" && answer != "yes" {
				fmt.Fprintln(os.Stderr, "aborted")
				return apperr.ExitCLIValidation
			}
		} else {
			fmt.Fprintf(os.Stderr, "permanent removal requires `--yes` or `--confirm %s`\n", name)
			return apperr.ExitCLIValidation
		}
	}
	store, err := openServices()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	rec, ok, err := store.Get(name)
	if err != nil || !ok {
		fmt.Fprintf(os.Stderr, "unknown service %q\n", name)
		return apperr.ExitCLIValidation
	}
	if forgetLocal {
		if err := forgetLocalService(store, rec, ops); err != nil {
			fmt.Fprintf(os.Stderr, "service remove --forget-local: %v\n", err)
			return apperr.ExitInternal
		}
		fmt.Printf("✓ forgot local service %s (remote route, if any, was not modified)\n", name)
		return apperr.ExitOK
	}
	k, keyID, err := loadKeyForProfile(rec.Profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "not enrolled in profile %q: run `ocliv login` first\n", rec.Profile)
		return apperr.ExitAuth
	}
	pubID, err := removeServiceAuthoritatively(store, rec, k, keyID, ops)
	if err != nil {
		fmt.Fprintf(os.Stderr, "service remove: %v\n", err)
		return apperr.ExitRelayTLS
	}
	if pubID != "" {
		fmt.Printf("✓ permanently removed service %s (publication %s revoked)\n", name, pubID)
	} else {
		fmt.Printf("✓ permanently removed service %s\n", name)
	}
	return apperr.ExitOK
}

func localTargetFromURL(raw string) (string, bool, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", false, err
	}
	if u.Scheme == "unix" {
		return "unix:" + u.Path, false, nil
	}
	h := u.Hostname()
	p := u.Port()
	if p == "" {
		return "", false, fmt.Errorf("local URL %q missing port", raw)
	}
	if _, err := strconv.Atoi(p); err != nil {
		return "", false, fmt.Errorf("local URL %q invalid port", raw)
	}
	if h == "::1" {
		return "[::1]:" + p, true, nil
	}
	return "127.0.0.1:" + p, false, nil
}
