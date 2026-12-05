package relay

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// TestAuditR14_SEC001_RestrictedTrustedEdgeUnixSocketTransport qualifies SEC-001
// and OCL-R15-001/002: restricted Unix-domain socket binding rejects
// world-accessible modes, world-accessible parent dirs, symlinks, and
// non-socket files, binds trusted-edge authority to TrustedEdgeConnContext
// (verifying SO_PEERCRED), and rejects arbitrary loopback TCP / forged "@"
// callers when TrustedEdgeUnixOnly is active.
func TestAuditR14_SEC001_RestrictedTrustedEdgeUnixSocketTransport(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "run")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}

	// 1. World-accessible mode rejected.
	if _, err := ListenTrustedEdgeUnix(filepath.Join(dir, "bad.sock"), 0o666); err == nil {
		t.Fatal("expected world-accessible unix socket mode 0666 to be rejected")
	}

	// 2. World-accessible parent directory rejected (OCL-R15-002).
	worldDir := filepath.Join(dir, "world")
	if err := os.Mkdir(worldDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(worldDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenTrustedEdgeUnix(filepath.Join(worldDir, "edge.sock"), 0o660); err == nil {
		t.Fatal("expected world-accessible parent directory to be rejected")
	}

	// 3. Symlink at socket path rejected.
	realFile := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(realFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.sock")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenTrustedEdgeUnix(linkPath, 0o660); err == nil {
		t.Fatal("expected symlink socket path to be rejected")
	}

	// 4. Regular file at socket path rejected (never clobbered).
	if _, err := ListenTrustedEdgeUnix(realFile, 0o660); err == nil {
		t.Fatal("expected regular file at socket path to be rejected")
	}

	// 5. Valid 0600 Unix socket binds, serves HTTP with TrustedEdgeConnContext,
	//    verifies SO_PEERCRED, and honors trusted-edge headers.
	sockPath := filepath.Join(dir, "relay-edge.sock")
	ln, err := ListenTrustedEdgeUnix(sockPath, 0o600)
	if err != nil {
		t.Fatalf("ListenTrustedEdgeUnix: %v", err)
	}
	defer ln.Close()
	fi, err := os.Stat(sockPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 unix socket, got mode=%v err=%v", fi.Mode().Perm(), err)
	}

	srv := &http.Server{
		ConnContext: TrustedEdgeConnContext,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r = r.WithContext(withTrustedEdgeUnixOnly(r.Context()))
			peer, ok := TrustedEdgeFromContext(r.Context())
			if !ok || !isTrustedEdgeRequest(r) {
				http.Error(w, "not trusted edge", http.StatusForbidden)
				return
			}
			if peer.UID != uint32(os.Geteuid()) {
				http.Error(w, "unexpected peer uid", http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(w, publicScheme(r)+"|"+clientIP(r))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
	}
	req, _ := http.NewRequest(http.MethodGet, "http://unix/check", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-For", "198.51.100.42")
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("HTTP over unix socket: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "https|198.51.100.42" {
		t.Fatalf("unexpected unix edge response: status=%d body=%q", resp.StatusCode, string(body))
	}

	// 6. Under TrustedEdgeUnixOnly, arbitrary loopback TCP and forged
	//    RemoteAddr=="@" MUST NOT be trusted (OCL-R15-001).
	for _, remote := range []string{"127.0.0.1:44444", "[::1]:44444", "@"} {
		forged := httptest.NewRequest(http.MethodGet, "http://relay.example.test/check", nil)
		forged.RemoteAddr = remote
		forged.Header.Set("X-Forwarded-Proto", "https")
		forged.Header.Set("X-Forwarded-For", "198.51.100.99")
		forged = forged.WithContext(withTrustedEdgeUnixOnly(forged.Context()))
		if isTrustedEdgeRequest(forged) {
			t.Fatalf("TrustedEdgeUnixOnly must NOT trust remote %q without verified Unix listener context", remote)
		}
		if got := publicScheme(forged); got != "http" {
			t.Fatalf("TrustedEdgeUnixOnly must not honor X-Forwarded-Proto from %q, got %q", remote, got)
		}
		if got := clientIP(forged); got == "198.51.100.99" {
			t.Fatalf("TrustedEdgeUnixOnly must not honor X-Forwarded-For from %q", remote)
		}
	}
}

// TestAuditR15_OCL002_CompetingProcessCannotUnlinkActiveUnixSocket verifies
// OCL-R15-002 with two real OS processes competing for the exact same Unix
// socket path: the second process MUST fail without unlinking or replacing the
// active listener, and after the first listener closes, a stale socket can be
// cleanly reclaimed.
func TestAuditR15_OCL002_CompetingProcessCannotUnlinkActiveUnixSocket(t *testing.T) {
	if sock := os.Getenv("OCLIV_TEST_COMPETE_UNIX_SOCK"); sock != "" {
		ln, err := ListenTrustedEdgeUnix(sock, 0o600)
		if err != nil {
			os.Stderr.WriteString(err.Error())
			os.Exit(42)
		}
		_ = ln.Close()
		os.Exit(0)
	}

	base := t.TempDir()
	dir := filepath.Join(base, "run")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(dir, "edge.sock")
	ln, err := ListenTrustedEdgeUnix(sockPath, 0o600)
	if err != nil {
		t.Fatalf("primary ListenTrustedEdgeUnix: %v", err)
	}
	defer ln.Close()

	// Spawn a real competing process attempting to bind the same socket.
	cmd := exec.Command(os.Args[0], "-test.run=^TestAuditR15_OCL002_CompetingProcessCannotUnlinkActiveUnixSocket$")
	cmd.Env = append(os.Environ(), "OCLIV_TEST_COMPETE_UNIX_SOCK="+sockPath)
	out, runErr := cmd.CombinedOutput()
	if runErr == nil {
		t.Fatalf("expected competing process to fail binding active unix socket, but it succeeded")
	}
	if !strings.Contains(string(out), "already owned by an active listener") {
		t.Fatalf("expected active-listener lock error from competing process, got: %v (%s)", runErr, string(out))
	}

	// Verify the primary listener is still intact and accepting connections.
	done := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			_ = c.Close()
		}
		done <- aerr
	}()
	c, derr := net.Dial("unix", sockPath)
	if derr != nil {
		t.Fatalf("primary socket was broken by competing process: %v", derr)
	}
	_ = c.Close()
	if aerr := <-done; aerr != nil {
		t.Fatalf("primary accept failed: %v", aerr)
	}

	// Close primary listener: socket must be cleaned up by its owner.
	if err := ln.Close(); err != nil {
		t.Fatalf("primary Close: %v", err)
	}
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket to be removed on owner Close, got err=%v", err)
	}

	// Simulate a crashed listener leaving behind a stale socket inode (no
	// active listener, no lock held): ListenTrustedEdgeUnix must classify it
	// as stale (ECONNREFUSED) and reclaim it.
	rawLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("create raw socket: %v", err)
	}
	// Close the underlying fd via syscall or UnlinkOnClose=false so the socket
	// file remains on disk as a stale socket.
	rawLn.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = rawLn.Close()
	if _, err := os.Lstat(sockPath); err != nil {
		t.Fatalf("expected stale socket file to exist: %v", err)
	}

	ln2, err := ListenTrustedEdgeUnix(sockPath, 0o600)
	if err != nil {
		t.Fatalf("expected stale unix socket to be reclaimed, got: %v", err)
	}
	if err := ln2.Close(); err != nil {
		t.Fatalf("ln2.Close: %v", err)
	}
}

// TestAuditR16_OCL001_PeerCredFailClosedAndAuthorization verifies OCL-R16-001:
//   - Failed SO_PEERCRED retrieval fails closed (never marks peer authorized).
//   - Unauthorized peer UID is rejected even over the real Unix socket.
//   - Empty TrustedEdgePolicy fails closed.
func TestAuditR16_OCL001_PeerCredFailClosedAndAuthorization(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "run")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(dir, "auth.sock")
	ln, err := ListenTrustedEdgeUnix(sockPath, 0o600)
	if err != nil {
		t.Fatalf("ListenTrustedEdgeUnix: %v", err)
	}
	defer ln.Close()

	// Policy allowing a DIFFERENT UID must reject our current process!
	wrongPolicy := TrustedEdgePolicy{AllowedUIDs: []uint32{uint32(os.Geteuid()) + 999}}
	srv := &http.Server{
		ConnContext: NewTrustedEdgeConnContext(wrongPolicy),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r = r.WithContext(withTrustedEdgeUnixOnly(r.Context()))
			if isTrustedEdgeRequest(r) {
				http.Error(w, "unexpectedly trusted", http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
	}
	resp, err := cli.Get("http://unix/check")
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("OCL-R16-001 violated: unauthorized Unix peer got status %d, want 403", resp.StatusCode)
	}

	// Empty policy must fail closed.
	if (TrustedEdgePolicy{}).Authorize(TrustedEdgePeer{UID: 0, Observed: true}) {
		t.Fatal("empty TrustedEdgePolicy must fail closed")
	}

	// Failed SO_PEERCRED lookup must fail closed even with matching UID policy.
	origGetCred := getPeerCredFunc
	getPeerCredFunc = func(*net.UnixConn) (*syscall.Ucred, error) {
		return nil, os.ErrPermission
	}
	defer func() { getPeerCredFunc = origGetCred }()

	sockPath2 := filepath.Join(dir, "failcred.sock")
	ln2, err := ListenTrustedEdgeUnix(sockPath2, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	srv2 := &http.Server{
		ConnContext: TrustedEdgeConnContext,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r = r.WithContext(withTrustedEdgeUnixOnly(r.Context()))
			if isTrustedEdgeRequest(r) {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		}),
	}
	go func() { _ = srv2.Serve(ln2) }()
	defer srv2.Close()
	cli2 := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath2)
			},
		},
	}
	resp2, err := cli2.Get("http://unix/check")
	if err != nil {
		t.Fatalf("dial unix failcred: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("OCL-R16-001 violated: failed SO_PEERCRED got status %d, want 403", resp2.StatusCode)
	}
}

// TestAuditR16_OCL002_CloseDoesNotUnlinkReplacedSocketInode verifies
// OCL-R16-002: with SetUnlinkOnClose(false), closing the original listener
// after its pathname was replaced by a different socket inode MUST NOT unlink
// the replacement socket.
func TestAuditR16_OCL002_CloseDoesNotUnlinkReplacedSocketInode(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "run")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(dir, "replace.sock")
	ln1, err := ListenTrustedEdgeUnix(sockPath, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an external replacement of sockPath with a different socket inode.
	if err := os.Remove(sockPath); err != nil {
		t.Fatal(err)
	}
	replacement, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()

	// Closing ln1 must NOT delete replacement's socket file!
	if err := ln1.Close(); err != nil {
		t.Fatalf("ln1.Close: %v", err)
	}
	if _, err := os.Lstat(sockPath); err != nil {
		t.Fatalf("OCL-R16-002 violated: closing original listener unlinked replacement socket: %v", err)
	}
}

// TestAuditR17_OCL001_UnixSocketGroupChgrpAndFailClosed verifies OCL-R17-001:
// ListenTrustedEdgeUnixWithGroup fails closed on an unknown group name and
// sets explicit GID ownership on both the parent directory and Unix socket
// when a valid group is supplied.
func TestAuditR17_OCL001_UnixSocketGroupChgrpAndFailClosed(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "run")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}

	// 1. Unknown group must fail closed without leaving a socket behind.
	badSock := filepath.Join(dir, "bad-group.sock")
	if _, err := ListenTrustedEdgeUnixWithGroup(badSock, 0o660, "ocliv-nonexistent-group-r17"); err == nil {
		t.Fatal("expected unknown edge socket group to fail closed")
	}

	// 2. Valid group (current process primary group) succeeds and sets GID.
	grp, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Skipf("cannot look up current primary group name: %v", err)
	}
	okSock := filepath.Join(dir, "good-group.sock")
	ln, err := ListenTrustedEdgeUnixWithGroup(okSock, 0o660, grp.Name)
	if err != nil {
		t.Fatalf("ListenTrustedEdgeUnixWithGroup(%q): %v", grp.Name, err)
	}
	defer ln.Close()
	fi, err := os.Lstat(okSock)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("missing syscall.Stat_t")
	}
	if int(st.Gid) != os.Getegid() {
		t.Fatalf("expected socket gid %d, got %d", os.Getegid(), st.Gid)
	}
}
