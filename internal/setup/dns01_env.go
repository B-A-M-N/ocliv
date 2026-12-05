package setup

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/B-A-M-N/ocliv/internal/secfile"
)

var validEnvVarRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

// DefaultCaddyDNS01EnvPath is the root-only environment file consumed by
// caddy.service for ACME DNS-01 challenges (OCL-R14-013).
const DefaultCaddyDNS01EnvPath = "/etc/ocliv/caddy-dns01.env"

// DefaultCaddyDNS01DropInPath is the systemd drop-in that binds
// DefaultCaddyDNS01EnvPath to caddy.service without placing secrets in unit
// files, CLI arguments, or setup state JSON.
const DefaultCaddyDNS01DropInPath = "/etc/systemd/system/caddy.service.d/ocliv-dns01.conf"

// runCaddyRestart and runCaddyVerifyEnvFile are testable indirection points
// for coordinating systemd Caddy process transitions after DNS-01 drop-in
// installation (OCL-R15-013).
var runCaddyRestart = func() error {
	if err := runCmd("systemctl", "enable", "caddy"); err != nil {
		return err
	}
	return runCmd("systemctl", "restart", "caddy")
}

var runCaddyVerifyEnvFile = func(envOutPath string) error {
	out, err := exec.Command("systemctl", "show", "-p", "EnvironmentFiles", "--value", "caddy").CombinedOutput()
	if err != nil {
		return fmt.Errorf("verify caddy EnvironmentFiles: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if !strings.Contains(string(out), envOutPath) {
		return fmt.Errorf("caddy effective systemd config does not include EnvironmentFile %s", envOutPath)
	}
	return nil
}

// EdgeVerificationMode distinguishes lightweight socket inspection from strict
// fail-closed production verification (OCL-R19-006).
type EdgeVerificationMode int

const (
	EdgeInspectionOnly EdgeVerificationMode = iota
	EdgeProductionVerification
)

// EdgeVerificationResult separates socket metadata inspection, direct Caddy
// service-identity peer acceptance, and actual running-Caddy forwarding
// verification (OCL-R18-006, OCL-R19-005).
type EdgeVerificationResult struct {
	SocketPresent         bool
	OwnershipVerified     bool
	PermissionsVerified   bool
	CaddyIdentityAccepted bool
	RunningCaddyVerified  bool
	ForwardingVerified    bool
}

// ResolveControlHostFromEnv resolves the canonical relay control authority
// (Host header) from the rendered relay.env: single-host deployments use
// OCLIV_RELAY_HOST, while wildcard deployments default to "relay." +
// OCLIV_DOMAIN (OCL-R19-004).
func ResolveControlHostFromEnv(deployDir, fallbackDomain string) string {
	var relayHost, domain string
	if raw, err := os.ReadFile(filepath.Join(deployDir, "relay.env")); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "OCLIV_RELAY_HOST":
				relayHost = strings.TrimSpace(v)
			case "OCLIV_DOMAIN":
				domain = strings.TrimSpace(v)
			}
		}
	}
	if relayHost != "" {
		return relayHost
	}
	if domain == "" {
		domain = strings.TrimSpace(fallbackDomain)
	}
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	if domain == "" {
		return ""
	}
	if strings.HasPrefix(domain, "relay.") {
		return domain
	}
	return "relay." + domain
}

// lookupExpectedEdgeOwnerIDs resolves the required uid/gid for production
// Unix-edge socket ownership verification; fails closed on any missing account
// or group (OCL-R19-006).
var lookupExpectedEdgeOwnerIDs = func() (uid int, gid int, err error) {
	if !serviceUserExists("caddy") {
		return 0, 0, fmt.Errorf("required caddy service account does not exist")
	}
	if !serviceUserExists(RelayUser) {
		return 0, 0, fmt.Errorf("required %s service account does not exist", RelayUser)
	}
	if !groupExists(EdgeAccessGroup) {
		return 0, 0, fmt.Errorf("required %s edge access group does not exist", EdgeAccessGroup)
	}
	u, err := user.Lookup(RelayUser)
	if err != nil {
		return 0, 0, fmt.Errorf("lookup %s uid: %w", RelayUser, err)
	}
	uid, err = strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse %s uid: %w", RelayUser, err)
	}
	g, err := user.LookupGroup(EdgeAccessGroup)
	if err != nil {
		return 0, 0, fmt.Errorf("lookup %s gid: %w", EdgeAccessGroup, err)
	}
	gid, err = strconv.Atoi(g.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse %s gid: %w", EdgeAccessGroup, err)
	}
	return uid, gid, nil
}

// runCaddyEdgePeerProbe verifies that the actual Caddy service identity can
// connect to sockPath and is accepted by the relay as a trusted edge peer
// (returning HTTP 401 on /v1/agent/connect for the canonical relayHost rather
// than 403 TLS-required or 421 Misdirected Request, OCL-R18-006, OCL-R19-004,
// OCL-R19-006). Never falls back to a plain privileged dial in production mode.
var runCaddyEdgePeerProbe = func(sockPath, relayHost string) error {
	if !serviceUserExists("caddy") {
		return fmt.Errorf("cannot run Caddy edge peer probe: caddy service user does not exist")
	}
	host := strings.TrimSpace(relayHost)
	if host == "" {
		return fmt.Errorf("cannot run Caddy edge peer probe: canonical relay control hostname is empty")
	}
	probeCode := strings.Join([]string{
		"import socket, sys",
		"s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)",
		"s.settimeout(3.0)",
		"s.connect(sys.argv[1])",
		"req = f'GET /v1/agent/connect HTTP/1.1\\r\\nHost: {sys.argv[2]}\\r\\nX-Forwarded-Proto: https\\r\\nConnection: close\\r\\n\\r\\n'",
		"s.sendall(req.encode())",
		"data = s.recv(512).decode('utf-8', 'replace')",
		"s.close()",
		"line = data.splitlines()[0] if data else ''",
		"print(line)",
		"sys.exit(0 if ' 401 ' in line else 1)",
	}, "\n")
	out, err := exec.Command("runuser", "-u", "caddy", "--", "python3", "-c", probeCode, sockPath, host).CombinedOutput()
	if err != nil {
		return fmt.Errorf("caddy trusted-edge peer probe on %s (Host: %s) failed: %v (%s)", sockPath, host, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RelayHandshakeBoundaryBody is the exact canonical response body emitted by
// Ocliv's /v1/agent/connect handler when a trusted-edge request reaches the
// relay handshake boundary without agent headers (OCL-R21-004).
const RelayHandshakeBoundaryBody = "missing agent handshake"

func inspectRunningCaddyInvocation() (pid int, invID string, err error) {
	out, err := exec.Command("systemctl", "show", "caddy", "--property=ActiveState,SubState,MainPID,InvocationID").CombinedOutput()
	if err != nil {
		return 0, "", fmt.Errorf("inspect running caddy.service: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	props := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			props[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	pid, _ = strconv.Atoi(props["MainPID"])
	invID = props["InvocationID"]
	if props["ActiveState"] != "active" || props["SubState"] != "running" || pid <= 0 || invID == "" {
		return 0, "", fmt.Errorf("running caddy.service not active/running: state=%s/%s pid=%d", props["ActiveState"], props["SubState"], pid)
	}
	return pid, invID, nil
}

// VerifyHandshakeBoundaryResponse checks that a forwarding probe response came
// from Ocliv's exact /v1/agent/connect handshake boundary (HTTP 401 + bounded
// body "missing agent handshake"), rejecting unrelated 401 handlers (OCL-R21-004).
func VerifyHandshakeBoundaryResponse(statusCode int, body []byte) error {
	trimmed := strings.TrimSpace(string(body))
	if statusCode != http.StatusUnauthorized || trimmed != RelayHandshakeBoundaryBody {
		return fmt.Errorf("unexpected relay handshake boundary response: status=%d body=%q (want 401 %q)", statusCode, trimmed, RelayHandshakeBoundaryBody)
	}
	return nil
}

// runRunningCaddyForwardProbe verifies that the actual running caddy.service
// process is active with a stable InvocationID across the probe and forwards a
// real HTTPS request for relayHost to Ocliv's /v1/agent/connect boundary
// (OCL-R20-007, OCL-R21-004, OCL-R21-005). Uses bounded retries for
// transitional initial certificate acquisition.
var runRunningCaddyForwardProbe = func(relayHost string) error {
	host := strings.TrimSpace(relayHost)
	if host == "" {
		return fmt.Errorf("cannot verify running Caddy forwarding: relay control hostname is empty")
	}
	_, invBefore, err := inspectRunningCaddyInvocation()
	if err != nil {
		return err
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true, // local loopback forwarding diagnostic; external TLS verified separately
		},
		DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Second)
		}
		req, rerr := http.NewRequest(http.MethodGet, "https://127.0.0.1:443/v1/agent/connect", nil)
		if rerr != nil {
			return rerr
		}
		req.Host = host
		resp, derr := cli.Do(req)
		if derr != nil {
			lastErr = fmt.Errorf("running Caddy forwarding probe to https://127.0.0.1:443/v1/agent/connect (Host: %s) failed: %w", host, derr)
			continue
		}
		body, berr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if berr != nil {
			lastErr = fmt.Errorf("read Caddy forwarding probe body: %w", berr)
			continue
		}
		if verr := VerifyHandshakeBoundaryResponse(resp.StatusCode, body); verr != nil {
			lastErr = fmt.Errorf("running Caddy forwarding probe (Host: %s): %w", host, verr)
			continue
		}
		_, invAfter, aerr := inspectRunningCaddyInvocation()
		if aerr != nil {
			return aerr
		}
		if invAfter != invBefore {
			return fmt.Errorf("running caddy.service InvocationID changed during forwarding probe (%s -> %s)", invBefore, invAfter)
		}
		return nil
	}
	return lastErr
}

// VerifyRunningCaddyForwarding executes the topology-independent running-Caddy
// forwarding verification against relayHost (OCL-R21-006).
func VerifyRunningCaddyForwarding(relayHost string) error {
	return runRunningCaddyForwardProbe(relayHost)
}

// VerifyEdgeConnectivity inspects socket type, permissions, ownership,
// Caddy-identity peer acceptance, and actual running-Caddy forwarding in
// strict EdgeProductionVerification mode (OCL-R17-005, OCL-R18-006,
// OCL-R19-004..006, OCL-R20-007).
func VerifyEdgeConnectivity(sockPath, relayHost string) (EdgeVerificationResult, error) {
	return VerifyEdgeConnectivityWithMode(sockPath, relayHost, EdgeProductionVerification)
}

// VerifyEdgeConnectivityWithMode executes either lightweight socket inspection
// (EdgeInspectionOnly) or fail-closed production verification
// (EdgeProductionVerification). Direct Unix peer probing sets
// CaddyIdentityAccepted=true; RunningCaddyVerified and ForwardingVerified are
// set ONLY after runRunningCaddyForwardProbe confirms actual forwarding
// through the running Caddy service (OCL-R19-005, OCL-R20-007).
func VerifyEdgeConnectivityWithMode(sockPath, relayHost string, mode EdgeVerificationMode) (EdgeVerificationResult, error) {
	var res EdgeVerificationResult
	fi, err := os.Lstat(sockPath)
	if err != nil {
		return res, fmt.Errorf("verify trusted-edge Unix socket %s: %w", sockPath, err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return res, fmt.Errorf("verify trusted-edge Unix socket %s: not a Unix socket (mode %v)", sockPath, fi.Mode())
	}
	res.SocketPresent = true
	perm := fi.Mode().Perm()
	if perm&0o007 != 0 || (perm != 0o600 && perm != 0o660) {
		return res, fmt.Errorf("verify trusted-edge Unix socket %s: insecure mode %04o (want 0600 or 0660)", sockPath, perm)
	}
	res.PermissionsVerified = true
	if mode == EdgeInspectionOnly {
		conn, derr := net.DialTimeout("unix", sockPath, 2*time.Second)
		if derr != nil {
			return res, fmt.Errorf("inspect trusted-edge Unix socket %s dial: %w", sockPath, derr)
		}
		_ = conn.Close()
		return res, nil
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return res, fmt.Errorf("verify trusted-edge Unix socket %s: missing stat ownership metadata", sockPath)
	}
	wantUID, wantGID, oerr := lookupExpectedEdgeOwnerIDs()
	if oerr != nil {
		return res, fmt.Errorf("verify trusted-edge Unix socket %s ownership: %w", sockPath, oerr)
	}
	if int(st.Uid) != wantUID || int(st.Gid) != wantGID {
		return res, fmt.Errorf("verify trusted-edge Unix socket %s: unexpected ownership uid=%d gid=%d (want %d:%d)", sockPath, st.Uid, st.Gid, wantUID, wantGID)
	}
	res.OwnershipVerified = true
	if err := runCaddyEdgePeerProbe(sockPath, relayHost); err != nil {
		return res, err
	}
	res.CaddyIdentityAccepted = true
	if err := runRunningCaddyForwardProbe(relayHost); err != nil {
		return res, err
	}
	res.RunningCaddyVerified = true
	res.ForwardingVerified = true
	return res, nil
}

// verifyEdgeSocketConnectable is the testable indirection point used by
// ActivateCaddyWithRequirements; it requires BOTH CaddyIdentityAccepted AND
// RunningCaddyVerified/ForwardingVerified before succeeding (OCL-R20-007).
var verifyEdgeSocketConnectable = func(sockPath, relayHost string) error {
	res, err := VerifyEdgeConnectivityWithMode(sockPath, relayHost, EdgeProductionVerification)
	if err != nil {
		return err
	}
	if !res.CaddyIdentityAccepted || !res.RunningCaddyVerified || !res.ForwardingVerified {
		return fmt.Errorf("edge verification incomplete: caddy_identity=%v running_caddy=%v forwarding=%v",
			res.CaddyIdentityAccepted, res.RunningCaddyVerified, res.ForwardingVerified)
	}
	return nil
}

// validateSystemdEnvValue verifies that a single-line secret can be safely
// serialized in a systemd EnvironmentFile assignment without control
// characters, quotes, or backslashes that systemd would reinterpret or strip
// (OCL-R15-014).
func validateSystemdEnvValue(secret string) error {
	if secret == "" {
		return fmt.Errorf("DNS-01 credential file is empty")
	}
	for i := 0; i < len(secret); i++ {
		c := secret[i]
		if c < 0x21 || c == 0x7f || c == '"' || c == '\'' || c == '\\' {
			return fmt.Errorf("DNS-01 credential contains unsupported systemd EnvironmentFile character (byte 0x%02x)", c)
		}
	}
	return nil
}

// InstallCaddyDNS01Env loads a protected DNS-01 credential file at the
// provisioning boundary, installs Caddy's root-only EnvironmentFile + systemd
// drop-in through the managed-file rollback contract, and reloads systemd
// (OCL-R14-013, OCL-R15-013, OCL-R15-014).
func InstallCaddyDNS01Env(envVar, tokenFilePath string) error {
	return InstallCaddyDNS01EnvTo(envVar, tokenFilePath, DefaultCaddyDNS01EnvPath, DefaultCaddyDNS01DropInPath)
}

// InstallCaddyDNS01EnvTo is the testable provisioning adapter for ACME DNS-01
// credentials. It loads tokenFilePath via single-FD O_NOFOLLOW +
// PrivilegedSetupSecretPolicy, installs envOutPath and dropInPath through
// installManagedFileMode, reloads systemd via runDaemonReload, and rolls back
// BOTH files as one provisioning obligation on any failure.
func InstallCaddyDNS01EnvTo(envVar, tokenFilePath, envOutPath, dropInPath string) error {
	return InstallCaddyDNS01EnvWithReload(envVar, tokenFilePath, envOutPath, dropInPath, runDaemonReload)
}

// InstallCaddyDNS01EnvWithReload is InstallCaddyDNS01EnvTo with an explicit
// systemd daemon-reload callback for cross-package tests.
func InstallCaddyDNS01EnvWithReload(envVar, tokenFilePath, envOutPath, dropInPath string, reloadFn func() error) error {
	if reloadFn == nil {
		reloadFn = runDaemonReload
	}
	envVar = strings.TrimSpace(envVar)
	if !validEnvVarRe.MatchString(envVar) {
		return fmt.Errorf("invalid DNS-01 environment variable name %q", envVar)
	}
	rawSecret, err := secfile.ReadProtectedFileWithPolicy(strings.TrimSpace(tokenFilePath), secfile.PrivilegedSetupSecretPolicy(8192))
	if err != nil {
		return fmt.Errorf("load DNS-01 credential file: %w", err)
	}
	secret := strings.TrimSpace(string(rawSecret))
	if err := validateSystemdEnvValue(secret); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(envOutPath), 0o700); err != nil {
		return fmt.Errorf("create Caddy DNS-01 env dir: %w", err)
	}
	envContent := []byte(ManagedMarker + " (Caddy DNS-01 credential)\n" + envVar + "=" + secret + "\n")
	if err := installManagedFileMode(envOutPath, envContent, 0o600, nil); err != nil {
		return fmt.Errorf("install Caddy DNS-01 env file: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(dropInPath), 0o755); err != nil {
		_, _ = RollbackInstalled(envOutPath)
		return fmt.Errorf("create Caddy drop-in dir: %w", err)
	}
	dropIn := []byte(fmt.Sprintf("%s (Caddy DNS-01 drop-in)\n[Service]\nEnvironmentFile=%s\n", ManagedMarker, envOutPath))
	if err := installManagedFileMode(dropInPath, dropIn, 0o644, func(string) error {
		return reloadFn()
	}); err != nil {
		_, _ = RollbackInstalled(envOutPath)
		return fmt.Errorf("install Caddy DNS-01 drop-in: %w", err)
	}
	return nil
}

// EdgeActivationRequirements captures every change that requires a full Caddy
// process restart rather than a configuration-only reload (OCL-R16-013):
//   - CredentialChanged: new EnvironmentFile drop-in for DNS-01
//   - GroupChanged: supplementary group membership (ocliv-edge) updated
//   - UnitChanged: systemd unit or drop-in modified
//   - TransportChanged: loopback TCP -> restricted Unix socket migration
type EdgeActivationRequirements struct {
	CredentialChanged bool
	GroupChanged      bool
	UnitChanged       bool
	TransportChanged  bool
	EdgeSocket        string
	RelayHost         string
}

// NeedsRestart reports whether a running Caddy process must be restarted to
// acquire updated environment variables, supplementary groups, or transport
// permissions.
func (r EdgeActivationRequirements) NeedsRestart() bool {
	return r.CredentialChanged || r.GroupChanged || r.UnitChanged || r.TransportChanged
}

// ActivateCaddy brings the Caddy edge up after configuration and optional
// DNS-01 credential installation (OCL-R15-013).
func ActivateCaddy(dns01Installed bool) error {
	return ActivateCaddyWithRequirements(EdgeActivationRequirements{
		CredentialChanged: dns01Installed,
	})
}

// ActivateCaddyWithRequirements coordinates systemd daemon-reload, Caddy
// reload-or-restart, and post-transition credential + edge-socket verification
// based on the exact transition requirements (OCL-R16-013, OCL-R17-005).
func ActivateCaddyWithRequirements(req EdgeActivationRequirements) error {
	if !req.NeedsRestart() {
		if err := ActivateAndReloadCaddy(); err != nil {
			return err
		}
		// OCL-R21-006: Apply running-Caddy forwarding verification across
		// supported non-Unix topologies as well when RelayHost is specified.
		if strings.TrimSpace(req.RelayHost) != "" {
			if err := VerifyRunningCaddyForwarding(strings.TrimSpace(req.RelayHost)); err != nil {
				return err
			}
		}
		return nil
	}
	if err := runDaemonReload(); err != nil {
		return fmt.Errorf("reload systemd before Caddy restart: %w", err)
	}
	if err := runCaddyRestart(); err != nil {
		return fmt.Errorf("restart Caddy to apply edge transition: %w", err)
	}
	if req.CredentialChanged {
		if err := runCaddyVerifyEnvFile(DefaultCaddyDNS01EnvPath); err != nil {
			return err
		}
	}
	if req.TransportChanged && strings.TrimSpace(req.EdgeSocket) != "" {
		if err := verifyEdgeSocketConnectable(strings.TrimSpace(req.EdgeSocket), strings.TrimSpace(req.RelayHost)); err != nil {
			return err
		}
	} else if strings.TrimSpace(req.RelayHost) != "" {
		if err := VerifyRunningCaddyForwarding(strings.TrimSpace(req.RelayHost)); err != nil {
			return err
		}
	}
	return nil
}
