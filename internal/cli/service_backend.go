package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/B-A-M-N/ocliv/internal/apperr"
	"github.com/B-A-M-N/ocliv/internal/config"
)

// normalizeManagedBackendConfig resolves and validates managed backend paths
// consistently for both `service add` and `service update` (P1-10).
func normalizeManagedBackendConfig(execBin, workDir, envFile string) (string, string, string, error) {
	if execBin != "" {
		if !filepath.IsAbs(execBin) {
			resolved, err := exec.LookPath(execBin)
			if err != nil {
				return "", "", "", fmt.Errorf("managed executable %q not found on PATH: %w", execBin, err)
			}
			execBin = resolved
		}
		abs, err := filepath.Abs(execBin)
		if err != nil {
			return "", "", "", fmt.Errorf("invalid executable path %q: %w", execBin, err)
		}
		execBin = abs
	}
	if workDir != "" {
		abs, err := filepath.Abs(workDir)
		if err != nil {
			return "", "", "", fmt.Errorf("invalid --workdir %q: %w", workDir, err)
		}
		workDir = abs
	}
	if envFile != "" {
		abs, err := filepath.Abs(envFile)
		if err != nil {
			return "", "", "", fmt.Errorf("invalid --env-file %q: %w", envFile, err)
		}
		envFile = abs
	}
	return execBin, workDir, envFile, nil
}

// ResolvedBackendExecutionSpec holds the single-read resolved environment and
// its domain-separated keyed commitment so launch and runtime evidence describe
// the EXACT same bytes without a second read race (OCL-R11-012).
type ResolvedBackendExecutionSpec struct {
	Env           []string
	EnvCommitment string
	ConfigDigest  string
}

// loadBackendEnvFileStrict reads a configured backend env file via O_NOFOLLOW +
// O_NONBLOCK, failing closed if the file is missing, unreadable, symlinked, or
// malformed, and merges entries deterministically over baseEnv without duplicates (P1-11).
func loadBackendEnvFileStrict(path string, baseEnv []string) ([]string, error) {
	env, _, err := loadBackendEnvFileWithCommitment(path, baseEnv, "", "", "")
	return env, err
}

func loadBackendEnvFileWithCommitment(path string, baseEnv []string, profile, serviceID, serviceName string) ([]string, string, error) {
	raw, err := readProtectedEnvFileBytes(path)
	if err != nil {
		return nil, "", err
	}
	if strings.ContainsRune(string(raw), '\x00') {
		return nil, "", fmt.Errorf("backend env-file %s contains NUL byte", path)
	}
	overrides := map[string]string{}
	var order []string
	for idx, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return nil, "", fmt.Errorf("backend env-file %s line %d: expected KEY=VALUE", path, idx+1)
		}
		k := strings.TrimSpace(line[:eq])
		v := line[eq+1:]
		if !isValidEnvKey(k) {
			return nil, "", fmt.Errorf("backend env-file %s line %d: invalid env key %q", path, idx+1, k)
		}
		if _, exists := overrides[k]; !exists {
			order = append(order, k)
		}
		overrides[k] = v
	}
	// Replace existing baseEnv keys deterministically; append new keys in order.
	out := make([]string, 0, len(baseEnv)+len(order))
	replaced := map[string]bool{}
	for _, entry := range baseEnv {
		if eq := strings.IndexByte(entry, '='); eq > 0 {
			k := entry[:eq]
			if v, ok := overrides[k]; ok {
				if !replaced[k] {
					out = append(out, k+"="+v)
					replaced[k] = true
				}
				continue
			}
		}
		out = append(out, entry)
	}
	for _, k := range order {
		if !replaced[k] {
			out = append(out, k+"="+overrides[k])
		}
	}
	commitment := computeEnvCommitment(profile, serviceID, serviceName, raw)
	return out, commitment, nil
}

// resolveBackendExecutionSpec resolves a managed backend's effective
// environment and config digest from ONE protected file read (OCL-R11-012).
func resolveBackendExecutionSpec(rec config.ServiceRecord, baseEnv []string) (ResolvedBackendExecutionSpec, error) {
	var spec ResolvedBackendExecutionSpec
	svcID := ""
	if rec.Identity != nil {
		svcID = rec.Identity.ServiceID
	}
	if rec.BackendEnvFile != "" {
		env, commitment, err := loadBackendEnvFileWithCommitment(rec.BackendEnvFile, baseEnv, rec.Profile, svcID, rec.Name)
		if err != nil {
			return spec, err
		}
		spec.Env = env
		spec.EnvCommitment = commitment
	}
	digest, err := computeServiceConfigDigestStrict(rec, spec.EnvCommitment)
	if err != nil {
		return spec, err
	}
	spec.ConfigDigest = digest
	return spec, nil
}

func isValidEnvKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func buildHTTPPublisherArgs(rec config.ServiceRecord) ([]string, error) {
	target, _, err := localTargetFromURL(rec.LocalURL)
	if err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || port == "" {
		return nil, fmt.Errorf("invalid local HTTP target %q: missing port", rec.LocalURL)
	}
	args := []string{port, "--name", canonicalHTTPLabel(rec.Name), "--persistent"}
	if host != "" && host != "127.0.0.1" && host != "localhost" {
		args = append(args, "--upstream-host", host)
	}
	if rec.RelayURL != "" {
		args = append(args, "--relay", rec.RelayURL)
	}
	if rec.Auth == "public" {
		args = append(args, "--public")
	}
	return args, nil
}

func startServiceForeground(rec config.ServiceRecord) int {
	if rec.Profile != "" && rec.Profile != "default" {
		_ = os.Setenv("OCLIV_PROFILE", rec.Profile)
	}
	if rec.Type == "mcp" {
		args := []string{"--auth", rec.Auth, "--name", rec.Name}
		if rec.RelayURL != "" {
			args = append(args, "--relay", rec.RelayURL)
		}
		if len(rec.StdioCmd) > 0 {
			args = append(args, "--stdio", "--")
			args = append(args, rec.StdioCmd...)
		} else {
			args = append(args, "--local", rec.LocalURL)
		}
		return runMCPPublish(args, false)
	}
	args, err := buildHTTPPublisherArgs(rec)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitCLIValidation
	}
	return cmdTunnel(args)
}

func cmdServiceRunPublisher(argv []string) int {
	var name, profile string
	for i := 0; i < len(argv); i++ {
		if argv[i] == "--name" || strings.HasPrefix(argv[i], "--name=") {
			v, ok := mcpFlagValue(argv, &i, "name")
			if !ok {
				return apperr.ExitCLIValidation
			}
			name = v
		} else if argv[i] == "--profile" || strings.HasPrefix(argv[i], "--profile=") {
			v, ok := mcpFlagValue(argv, &i, "profile")
			if !ok {
				return apperr.ExitCLIValidation
			}
			profile = v
		}
	}
	if name == "" {
		fmt.Fprintln(os.Stderr, "usage: ocliv service run-publisher --name NAME [--profile PROFILE]")
		return apperr.ExitCLIValidation
	}
	if profile == "" {
		profile = config.ActiveProfile()
	}
	store, err := openServicesForProfile(profile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	rec, ok, err := store.Get(name)
	if err != nil || !ok {
		fmt.Fprintf(os.Stderr, "unknown service %q in profile %q\n", name, profile)
		return apperr.ExitCLIValidation
	}
	if rec.DesiredState != config.DesiredEnabled {
		fmt.Fprintf(os.Stderr, "service %q desired state is %q (must be enabled); refusing to publish\n", name, rec.DesiredState)
		return apperr.ExitAuth
	}
	if len(rec.StdioCmd) == 0 && rec.LocalURL == "" {
		fmt.Fprintf(os.Stderr, "service %q has neither stdio command nor local URL\n", name)
		return apperr.ExitCLIValidation
	}
	var loadedKeyID string
	if k, keyID, kerr := loadKeyForProfile(profile); kerr == nil {
		loadedKeyID = keyID
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			// Give the foreground publisher time to complete its initial
			// tunnel attachment and persist its lease before periodic
			// reconciliation evaluates health (avoiding a T=0 self-restart).
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second):
			}
			_ = runServiceReconcilerLoop(ctx, store, name, k, keyID, defaultServiceOps(), 30*time.Second)
		}()
	}
	// Validate configuration translation BEFORE emitting loaded-configuration
	// evidence so invalid runtime arguments never publish false evidence (OCL-R6-003).
	if rec.Type != "mcp" {
		if _, err := buildHTTPPublisherArgs(rec); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return apperr.ExitCLIValidation
		}
	}
	if instID, err := writeRuntimeConfigEvidenceWithOpts(profile, rec, runtimeRolePublisher, RuntimeEvidenceOptions{
		PublicationID: rec.PublicationID,
		LoadedKeyID:   loadedKeyID,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not persist runtime config evidence for %q: %v\n", name, err)
	} else {
		defer removeRuntimeConfigEvidence(profile, name, runtimeRolePublisher, instID)
		unregister := registerActivePublisherEvidence(profile, name, instID, loadedKeyID)
		defer unregister()
	}
	return startServiceForeground(rec)
}

// cmdServiceRunBackend executes a managed backend with exact argument
// boundaries via exec.CommandContext (never flattened through a shell).
func cmdServiceRunBackend(argv []string) int {
	var name, profile string
	for i := 0; i < len(argv); i++ {
		if argv[i] == "--name" || strings.HasPrefix(argv[i], "--name=") {
			v, ok := mcpFlagValue(argv, &i, "name")
			if !ok {
				return apperr.ExitCLIValidation
			}
			name = v
		} else if argv[i] == "--profile" || strings.HasPrefix(argv[i], "--profile=") {
			v, ok := mcpFlagValue(argv, &i, "profile")
			if !ok {
				return apperr.ExitCLIValidation
			}
			profile = v
		}
	}
	if name == "" {
		fmt.Fprintln(os.Stderr, "usage: ocliv service run-backend --name NAME [--profile PROFILE]")
		return apperr.ExitCLIValidation
	}
	if profile == "" {
		profile = config.ActiveProfile()
	}
	store, err := openServicesForProfile(profile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	rec, ok, err := store.Get(name)
	if err != nil || !ok {
		fmt.Fprintf(os.Stderr, "unknown service %q in profile %q\n", name, profile)
		return apperr.ExitCLIValidation
	}
	if rec.BackendMode != config.BackendManaged || rec.BackendExec == "" {
		fmt.Fprintf(os.Stderr, "service %q is not a managed backend\n", name)
		return apperr.ExitCLIValidation
	}
	allowedToRun := rec.DesiredState == config.DesiredEnabled ||
		(rec.DesiredState == config.DesiredStarting && rec.StartupGeneration > 0)
	if !allowedToRun {
		fmt.Fprintf(os.Stderr, "service %q desired state is %q (must be enabled or starting with valid generation); refusing to start managed backend\n", name, rec.DesiredState)
		return apperr.ExitAuth
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd := exec.CommandContext(ctx, rec.BackendExec, rec.BackendArgs...)
	if rec.BackendWorkDir != "" {
		cmd.Dir = rec.BackendWorkDir
	}
	// OCL-R11-012: Resolve env file and config digest from ONE protected read
	// so launch environment and runtime evidence describe the exact same bytes.
	execSpec, eerr := resolveBackendExecutionSpec(rec, os.Environ())
	if eerr != nil {
		fmt.Fprintln(os.Stderr, "backend env-file error: "+eerr.Error())
		return apperr.ExitCLIValidation
	}
	if len(execSpec.Env) > 0 {
		cmd.Env = execSpec.Env
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	// OCL-R10-007: Start the actual child process BEFORE emitting runtime
	// configuration evidence so evidence proves real child-process creation,
	// child process start identity, and loaded environment commitment (without
	// storing raw secret values).
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	childPID := 0
	childStartID := ""
	if cmd.Process != nil {
		childPID = cmd.Process.Pid
		if sid, serr := readProcessStartID(childPID); serr == nil {
			childStartID = sid
		}
	}
	if instID, err := writeRuntimeConfigEvidenceWithOpts(profile, rec, runtimeRoleBackend, RuntimeEvidenceOptions{
		PublicationID: rec.PublicationID,
		EnvDigest:     execSpec.EnvCommitment,
		ConfigDigest:  execSpec.ConfigDigest,
		ExecPath:      rec.BackendExec,
		ChildPID:      childPID,
		ChildStartID:  childStartID,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not persist backend runtime config evidence for %q: %v\n", name, err)
	} else {
		defer removeRuntimeConfigEvidence(profile, name, runtimeRoleBackend, instID)
	}
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			// Intentional shutdown via SIGTERM/SIGINT from systemd or operator.
			return apperr.ExitOK
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	return apperr.ExitOK
}
