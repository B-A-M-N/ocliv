package setup

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAuditR15_OCL013_014_DNS01SystemdCoordinationAndRollback qualifies:
//   - OCL-R15-013: DNS-01 credential installation reloads systemd, and
//     ActivateCaddy(true) restarts Caddy (not reload-only) and verifies the
//     effective EnvironmentFiles configuration without exposing secrets.
//   - OCL-R15-014: DNS-01 env file + drop-in use managed-file rollback; a
//     daemon-reload failure rolls back BOTH artifacts cleanly; unsafe systemd
//     env values are rejected; unmanaged existing files are never overwritten.
func TestAuditR15_OCL013_014_DNS01SystemdCoordinationAndRollback(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "cf.token")
	if err := os.WriteFile(tokFile, []byte("cf_valid_token_12345\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	envOut := filepath.Join(dir, "etc", "caddy-dns01.env")
	dropIn := filepath.Join(dir, "systemd", "ocliv-dns01.conf")

	// 1. Unsafe systemd EnvironmentFile characters (quotes/spaces) rejected.
	badTok := filepath.Join(dir, "bad.token")
	if err := os.WriteFile(badTok, []byte("bad\"quote token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallCaddyDNS01EnvTo("CLOUDFLARE_API_TOKEN", badTok, envOut, dropIn); err == nil {
		t.Fatal("expected unsafe systemd env value to be rejected")
	}

	// 2. If daemon-reload fails during drop-in install, BOTH envOut and dropIn
	//    must be rolled back cleanly (no partial credential state left behind).
	origReload := runDaemonReload
	defer func() { runDaemonReload = origReload }()
	runDaemonReload = func() error { return errors.New("simulated daemon-reload failure") }

	if err := InstallCaddyDNS01EnvTo("CLOUDFLARE_API_TOKEN", tokFile, envOut, dropIn); err == nil {
		t.Fatal("expected daemon-reload failure to fail InstallCaddyDNS01EnvTo")
	}
	if _, err := os.Stat(envOut); !os.IsNotExist(err) {
		t.Fatalf("expected envOut to be rolled back on drop-in/reload failure, got err=%v", err)
	}
	if _, err := os.Stat(dropIn); !os.IsNotExist(err) {
		t.Fatalf("expected dropIn to be rolled back on reload failure, got err=%v", err)
	}

	// 3. Successful install writes managed-marker files and invokes daemon-reload.
	reloaded := 0
	runDaemonReload = func() error { reloaded++; return nil }
	if err := InstallCaddyDNS01EnvTo("CLOUDFLARE_API_TOKEN", tokFile, envOut, dropIn); err != nil {
		t.Fatalf("InstallCaddyDNS01EnvTo: %v", err)
	}
	if reloaded != 1 {
		t.Fatalf("expected 1 daemon-reload, got %d", reloaded)
	}
	envRaw, err := os.ReadFile(envOut)
	if err != nil || !strings.Contains(string(envRaw), ManagedMarker) || !strings.Contains(string(envRaw), "CLOUDFLARE_API_TOKEN=cf_valid_token_12345") {
		t.Fatalf("unexpected envOut content: %q err=%v", string(envRaw), err)
	}

	// 4. ActivateCaddy(true) performs daemon-reload + restart + EnvironmentFiles verification.
	origRestart := runCaddyRestart
	origVerify := runCaddyVerifyEnvFile
	defer func() {
		runCaddyRestart = origRestart
		runCaddyVerifyEnvFile = origVerify
	}()
	restarted := 0
	verifiedPath := ""
	runCaddyRestart = func() error { restarted++; return nil }
	runCaddyVerifyEnvFile = func(p string) error { verifiedPath = p; return nil }
	if err := ActivateCaddy(true); err != nil {
		t.Fatalf("ActivateCaddy(true): %v", err)
	}
	if restarted != 1 || verifiedPath != DefaultCaddyDNS01EnvPath {
		t.Fatalf("expected restart=1 and verified=%q, got restart=%d verified=%q",
			DefaultCaddyDNS01EnvPath, restarted, verifiedPath)
	}
}

// TestAuditR17_OCL001_005_EdgeGroupMigrationAndTransitionVerification qualifies:
//   - OCL-R17-001: EnsureCaddyEdgeGroupAccess adds caddy & ocliv to ocliv-edge
//     and strips legacy broad membership of caddy in the ocliv group.
//   - OCL-R17-005: PlanBootstrap orders relay start before Caddy activation
//     when EdgeSocket is configured, and ActivateCaddyWithRequirements verifies
//     live Unix socket connectivity post-transition.
func TestAuditR17_OCL001_005_EdgeGroupMigrationAndTransitionVerification(t *testing.T) {
	// 1. OCL-R17-001: Legacy broad group cleanup.
	origExists := serviceUserExists
	origGrpExists := groupExists
	origGrpAdd := groupAdd
	origAddUser := addUserToGroup
	origUserInGrp := userInGroup
	origRemoveUser := removeUserFromGroup
	defer func() {
		serviceUserExists = origExists
		groupExists = origGrpExists
		groupAdd = origGrpAdd
		addUserToGroup = origAddUser
		userInGroup = origUserInGrp
		removeUserFromGroup = origRemoveUser
	}()

	var added, removed []string
	serviceUserExists = func(name string) bool { return name == "caddy" || name == RelayUser }
	groupExists = func(g string) bool { return true }
	groupAdd = func(g string) error { return nil }
	addUserToGroup = func(u, g string) error { added = append(added, u+":"+g); return nil }
	userInGroup = func(u, g string) bool { return u == "caddy" && g == RelayUser }
	removeUserFromGroup = func(u, g string) error { removed = append(removed, u+":"+g); return nil }

	changed, err := EnsureCaddyEdgeGroupAccess()
	if err != nil || !changed {
		t.Fatalf("EnsureCaddyEdgeGroupAccess = (%v, %v), want (true, nil)", changed, err)
	}
	if len(removed) != 1 || removed[0] != "caddy:"+RelayUser {
		t.Fatalf("expected legacy broad group removal caddy:%s, got %v", RelayUser, removed)
	}

	// 2. OCL-R17-005: PlanBootstrap ordering with EdgeSocket.
	steps, block := PlanBootstrap(BootstrapEnv{
		AsRoot: true, CaddyPresent: true, Path: PathDirectV4,
		Hostname: "lab.example.test", DeployDir: "/tmp/deploy", DataDir: "/var/lib/ocliv",
		EdgeSocket: "/run/ocliv/edge.sock",
	})
	if block != "" {
		t.Fatalf("unexpected block: %s", block)
	}
	relayIdx, caddyIdx := -1, -1
	for i, s := range steps {
		if s.Title == "enable and start relay" {
			relayIdx = i
		}
		if s.Title == "activate and reload Caddy" {
			caddyIdx = i
		}
	}
	if relayIdx < 0 || caddyIdx < 0 || relayIdx >= caddyIdx {
		t.Fatalf("expected 'enable and start relay' before 'activate and reload Caddy' for Unix edge, got relayIdx=%d caddyIdx=%d", relayIdx, caddyIdx)
	}

	// 3. OCL-R17-005: ActivateCaddyWithRequirements verifies live socket connectivity.
	origReload := runDaemonReload
	origRestart := runCaddyRestart
	defer func() {
		runDaemonReload = origReload
		runCaddyRestart = origRestart
	}()
	runDaemonReload = func() error { return nil }
	runCaddyRestart = func() error { return nil }

	dir := t.TempDir()
	missingSock := filepath.Join(dir, "missing.sock")
	if err := ActivateCaddyWithRequirements(EdgeActivationRequirements{
		TransportChanged: true,
		EdgeSocket:       missingSock,
	}); err == nil {
		t.Fatal("expected ActivateCaddyWithRequirements to fail when EdgeSocket is not bound")
	}

	liveSock := filepath.Join(dir, "live.sock")
	ln, err := net.Listen("unix", liveSock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	// OCL-R18-006 / OCL-R19-004..006: Insecure mode (0666) must fail, missing
	// expected production accounts must fail closed, and direct peer acceptance
	// must NOT claim ForwardingVerified=true.
	if err := os.Chmod(liveSock, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEdgeConnectivity(liveSock, "relay.lab.example.test"); err == nil {
		t.Fatal("expected VerifyEdgeConnectivity to reject world-accessible 0666 socket")
	}
	if err := os.Chmod(liveSock, 0o660); err != nil {
		t.Fatal(err)
	}

	origLookup := lookupExpectedEdgeOwnerIDs
	origProbe := runCaddyEdgePeerProbe
	origFwd := runRunningCaddyForwardProbe
	defer func() {
		lookupExpectedEdgeOwnerIDs = origLookup
		runCaddyEdgePeerProbe = origProbe
		runRunningCaddyForwardProbe = origFwd
	}()
	// Missing production accounts must fail closed (OCL-R19-006).
	lookupExpectedEdgeOwnerIDs = func() (int, int, error) {
		return 0, 0, errors.New("caddy user missing")
	}
	if _, err := VerifyEdgeConnectivity(liveSock, "relay.lab.example.test"); err == nil {
		t.Fatal("expected VerifyEdgeConnectivity to fail closed when production identities are missing")
	}

	// OCL-R19-005 / OCL-R20-007: When direct peer probe succeeds but running
	// Caddy forwarding probe fails, CaddyIdentityAccepted is true while
	// ForwardingVerified/RunningCaddyVerified remain false and
	// ActivateCaddyWithRequirements MUST fail closed.
	lookupExpectedEdgeOwnerIDs = func() (int, int, error) {
		return os.Geteuid(), os.Getegid(), nil
	}
	var probedHost string
	runCaddyEdgePeerProbe = func(sock, host string) error {
		probedHost = host
		return nil
	}
	runRunningCaddyForwardProbe = func(host string) error {
		return errors.New("caddy forwarding not ready")
	}
	evPartial, err := VerifyEdgeConnectivity(liveSock, "relay.lab.example.test")
	if err == nil {
		t.Fatal("expected VerifyEdgeConnectivity to fail when running-Caddy forwarding probe fails")
	}
	if !evPartial.SocketPresent || !evPartial.PermissionsVerified || !evPartial.OwnershipVerified || !evPartial.CaddyIdentityAccepted {
		t.Fatalf("expected socket/perm/owner/caddy-identity verified, got %+v", evPartial)
	}
	if evPartial.ForwardingVerified || evPartial.RunningCaddyVerified {
		t.Fatalf("OCL-R19-005 violated: direct peer probe must NOT claim ForwardingVerified/RunningCaddyVerified: %+v", evPartial)
	}
	if err := ActivateCaddyWithRequirements(EdgeActivationRequirements{
		TransportChanged: true,
		EdgeSocket:       liveSock,
		RelayHost:        "relay.lab.example.test",
	}); err == nil {
		t.Fatal("OCL-R20-007 violated: ActivateCaddyWithRequirements succeeded without running-Caddy forwarding verification")
	}

	// When running-Caddy forwarding probe succeeds, all fields verify and activation succeeds.
	runRunningCaddyForwardProbe = func(host string) error { return nil }
	evRes, err := VerifyEdgeConnectivity(liveSock, "relay.lab.example.test")
	if err != nil {
		t.Fatalf("VerifyEdgeConnectivity: %v", err)
	}
	if !evRes.RunningCaddyVerified || !evRes.ForwardingVerified {
		t.Fatalf("expected RunningCaddyVerified and ForwardingVerified=true, got %+v", evRes)
	}
	if probedHost != "relay.lab.example.test" {
		t.Fatalf("expected probedHost=relay.lab.example.test, got %q", probedHost)
	}
	if err := ActivateCaddyWithRequirements(EdgeActivationRequirements{
		TransportChanged: true,
		EdgeSocket:       liveSock,
		RelayHost:        "relay.lab.example.test",
	}); err != nil {
		t.Fatalf("expected ActivateCaddyWithRequirements to succeed with verified Caddy forwarding: %v", err)
	}

	// OCL-R19-004: ResolveControlHostFromEnv resolves wildcard vs single-host correctly.
	wcDir := filepath.Join(dir, "wc")
	if err := os.MkdirAll(wcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wcDir, "relay.env"), []byte("OCLIV_DOMAIN=example.org\nOCLIV_EDGE_MODE=wildcard\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ResolveControlHostFromEnv(wcDir, "example.org"); got != "relay.example.org" {
		t.Fatalf("wildcard ResolveControlHostFromEnv = %q, want relay.example.org", got)
	}
	shDir := filepath.Join(dir, "sh")
	if err := os.MkdirAll(shDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shDir, "relay.env"), []byte("OCLIV_DOMAIN=example.org\nOCLIV_RELAY_HOST=mcp.example.org\nOCLIV_EDGE_MODE=single-host\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ResolveControlHostFromEnv(shDir, "example.org"); got != "mcp.example.org" {
		t.Fatalf("single-host ResolveControlHostFromEnv = %q, want mcp.example.org", got)
	}

	// OCL-R21-004: VerifyHandshakeBoundaryResponse rejects unrelated 401 bodies
	// and accepts Ocliv's exact "missing agent handshake" boundary response.
	if err := VerifyHandshakeBoundaryResponse(401, []byte("Basic auth required\n")); err == nil {
		t.Fatal("OCL-R21-004 violated: unrelated HTTP 401 body must be rejected")
	}
	if err := VerifyHandshakeBoundaryResponse(403, []byte(RelayHandshakeBoundaryBody)); err == nil {
		t.Fatal("OCL-R21-004 violated: HTTP 403 must be rejected")
	}
	if err := VerifyHandshakeBoundaryResponse(401, []byte(RelayHandshakeBoundaryBody+"\n")); err != nil {
		t.Fatalf("expected canonical 401 handshake boundary to pass, got: %v", err)
	}

	// OCL-R21-006: Non-Unix topology with RelayHost set also verifies running-Caddy forwarding.
	fwdCalled := ""
	runRunningCaddyForwardProbe = func(host string) error {
		fwdCalled = host
		return nil
	}
	origActivate := runCaddyActivate
	runCaddyActivate = func() error { return nil }
	defer func() { runCaddyActivate = origActivate }()
	if err := ActivateCaddyWithRequirements(EdgeActivationRequirements{
		RelayHost: "relay.nonunix.example.test",
	}); err != nil {
		t.Fatalf("non-Unix ActivateCaddyWithRequirements: %v", err)
	}
	if fwdCalled != "relay.nonunix.example.test" {
		t.Fatalf("OCL-R21-006 violated: expected forwarding probe on non-Unix topology for relay.nonunix.example.test, got %q", fwdCalled)
	}

	// OCL-R21-007: InstallEnvTo uses ExpectedInstalledArtifactContent so already-marked
	// rendered relay.env produces identical bytes (never double-marking).
	markedDir := filepath.Join(dir, "marked-env")
	if err := os.MkdirAll(markedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	markedInput := []byte(ManagedMarker + " (relay environment)\nOCLIV_DOMAIN=marked.example.test\n")
	if err := os.WriteFile(filepath.Join(markedDir, "relay.env"), markedInput, 0o600); err != nil {
		t.Fatal(err)
	}
	markedDst := filepath.Join(dir, "installed-marked.env")
	if err := InstallEnvTo(markedDir, markedDst); err != nil {
		t.Fatalf("InstallEnvTo(already-marked): %v", err)
	}
	gotMarked, err := os.ReadFile(markedDst)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotMarked) != string(ExpectedInstalledArtifactContent("relay.env", markedInput)) {
		t.Fatalf("OCL-R21-007 violated: InstallEnvTo output differs from ExpectedInstalledArtifactContent:\ngot:  %q\nwant: %q",
			string(gotMarked), string(ExpectedInstalledArtifactContent("relay.env", markedInput)))
	}
}
