package relay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// DefaultTrustedEdgeSocketPath is the canonical systemd RuntimeDirectory socket
// path for Caddy -> relay trusted-edge traffic (OCL-R15-001).
const DefaultTrustedEdgeSocketPath = "/run/ocliv/edge.sock"

// TrustedEdgePeer separates peer credential observation from explicit
// authorization (OCL-R16-001). A peer is trusted ONLY when Observed && Authorized.
type TrustedEdgePeer struct {
	UID        uint32
	GID        uint32
	PID        int32
	Observed   bool
	Authorized bool
}

// TrustedEdgePolicy defines which Unix-domain peer UIDs and/or GIDs are
// authorized to assert trusted-edge forwarded identity headers (OCL-R16-001).
// An empty policy fails closed (authorizes no peer).
type TrustedEdgePolicy struct {
	AllowedUIDs []uint32
	AllowedGIDs []uint32
}

// Authorize reports whether an observed peer satisfies this policy.
// Fails closed when !peer.Observed or when no allow-list is configured.
func (p TrustedEdgePolicy) Authorize(peer TrustedEdgePeer) bool {
	if !peer.Observed {
		return false
	}
	if len(p.AllowedUIDs) == 0 && len(p.AllowedGIDs) == 0 {
		return false
	}
	if len(p.AllowedUIDs) > 0 {
		matched := false
		for _, uid := range p.AllowedUIDs {
			if peer.UID == uid {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(p.AllowedGIDs) > 0 {
		matched := false
		for _, gid := range p.AllowedGIDs {
			if peer.GID == gid {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

type trustedEdgePeerCtxKey struct{}
type trustedEdgeUnixOnlyCtxKey struct{}

// getPeerCredFunc is a package-internal hook for testing SO_PEERCRED retrieval
// failures deterministically (OCL-R16-001).
var getPeerCredFunc = func(uc *net.UnixConn) (*syscall.Ucred, error) {
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *syscall.Ucred
	var gerr error
	if cerr := rawConn.Control(func(fd uintptr) {
		cred, gerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); cerr != nil {
		return nil, cerr
	}
	if gerr != nil {
		return nil, gerr
	}
	if cred == nil {
		return nil, errors.New("relay: SO_PEERCRED returned nil credentials")
	}
	return cred, nil
}

// NewTrustedEdgeConnContext returns an http.Server.ConnContext callback that
// observes Unix peer credentials via SO_PEERCRED and attaches trusted-edge
// authority ONLY when credential retrieval succeeds AND policy authorizes the
// peer (OCL-R16-001). Failed lookups, non-Unix connections, and unauthorized
// peers fail closed without attaching trusted-edge context.
func NewTrustedEdgeConnContext(policy TrustedEdgePolicy) func(context.Context, net.Conn) context.Context {
	return func(ctx context.Context, c net.Conn) context.Context {
		uc, ok := c.(*net.UnixConn)
		if !ok {
			return ctx
		}
		cred, err := getPeerCredFunc(uc)
		if err != nil || cred == nil {
			return ctx
		}
		peer := TrustedEdgePeer{
			UID:      cred.Uid,
			GID:      cred.Gid,
			PID:      cred.Pid,
			Observed: true,
		}
		if !policy.Authorize(peer) {
			return ctx
		}
		peer.Authorized = true
		return context.WithValue(ctx, trustedEdgePeerCtxKey{}, peer)
	}
}

// TrustedEdgeConnContext binds trusted-edge authority strictly to the current
// effective UID (convenience wrapper over NewTrustedEdgeConnContext).
func TrustedEdgeConnContext(ctx context.Context, c net.Conn) context.Context {
	return NewTrustedEdgeConnContext(TrustedEdgePolicy{
		AllowedUIDs: []uint32{uint32(os.Geteuid())},
	})(ctx, c)
}

// TrustedEdgeFromContext returns the verified and authorized Unix-edge peer
// attached by NewTrustedEdgeConnContext.
func TrustedEdgeFromContext(ctx context.Context) (TrustedEdgePeer, bool) {
	if ctx == nil {
		return TrustedEdgePeer{}, false
	}
	peer, ok := ctx.Value(trustedEdgePeerCtxKey{}).(TrustedEdgePeer)
	return peer, ok && peer.Observed && peer.Authorized
}

// isTrustedUnixEdgeRequest reports whether r arrived over a connection admitted
// through the restricted Unix-domain trusted-edge listener by an authorized
// peer. Never trusts a raw RemoteAddr == "@" string on its own (OCL-R15-001,
// OCL-R16-001).
func isTrustedUnixEdgeRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	_, ok := TrustedEdgeFromContext(r.Context())
	return ok
}

func withTrustedEdgeUnixOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, trustedEdgeUnixOnlyCtxKey{}, true)
}

func isTrustedEdgeUnixOnlyContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(trustedEdgeUnixOnlyCtxKey{}).(bool)
	return v
}

type trustedEdgeUnixListener struct {
	net.Listener
	sockPath  string
	lockFile  *os.File
	dev       uint64
	ino       uint64
	closeOnce sync.Once
}

func (l *trustedEdgeUnixListener) Close() error {
	var closeErr error
	l.closeOnce.Do(func() {
		// Underlying *net.UnixListener has SetUnlinkOnClose(false), so this
		// wrapper is the SOLE authority responsible for removing sockPath,
		// while still holding the exclusive ownership lock (OCL-R16-002).
		closeErr = l.Listener.Close()
		if l.ino != 0 {
			if fi, err := os.Lstat(l.sockPath); err == nil {
				if st, ok := fi.Sys().(*syscall.Stat_t); ok && uint64(st.Dev) == l.dev && uint64(st.Ino) == l.ino {
					_ = os.Remove(l.sockPath)
				}
			}
		}
		if l.lockFile != nil {
			_ = syscall.Flock(int(l.lockFile.Fd()), syscall.LOCK_UN)
			_ = l.lockFile.Close()
		}
	})
	return closeErr
}

// ListenTrustedEdgeUnix binds a restricted Unix-domain socket for the trusted
// local TLS edge (Caddy -> relay, SEC-001 / OCL-R15-002 / OCL-R16-002).
func ListenTrustedEdgeUnix(sockPath string, perm os.FileMode) (net.Listener, error) {
	return ListenTrustedEdgeUnixWithGroup(sockPath, perm, "")
}

// ListenTrustedEdgeUnixWithGroup binds a restricted Unix-domain socket and,
// when groupName is non-empty (e.g. "ocliv-edge"), explicitly assigns both the
// edge runtime directory and socket inode to that dedicated group so Caddy can
// connect without belonging to the relay's private application group (OCL-R17-001).
func ListenTrustedEdgeUnixWithGroup(sockPath string, perm os.FileMode, groupName string) (net.Listener, error) {
	sockPath = strings.TrimSpace(sockPath)
	if sockPath == "" {
		return nil, fmt.Errorf("relay: unix socket path is required")
	}
	if perm == 0 {
		perm = 0o660
	}
	if perm&0o007 != 0 {
		return nil, fmt.Errorf("relay: refusing world-accessible unix socket mode %04o", perm)
	}
	targetGID := -1
	if gName := strings.TrimSpace(groupName); gName != "" {
		grp, gerr := user.LookupGroup(gName)
		if gerr != nil {
			return nil, fmt.Errorf("relay: lookup edge socket group %q: %w", gName, gerr)
		}
		gid, perr := strconv.Atoi(grp.Gid)
		if perr != nil || gid < 0 {
			return nil, fmt.Errorf("relay: invalid gid %q for group %q", grp.Gid, gName)
		}
		targetGID = gid
	}
	dir := filepath.Dir(sockPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("relay: create unix socket dir: %w", err)
	}
	dfi, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("relay: stat unix socket dir: %w", err)
	}
	if dfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("relay: refusing symlinked unix socket dir %s", dir)
	}
	if !dfi.IsDir() {
		return nil, fmt.Errorf("relay: unix socket parent %s is not a directory", dir)
	}
	if dfi.Mode().Perm()&0o007 != 0 {
		return nil, fmt.Errorf("relay: refusing world-accessible unix socket dir %s (mode %04o)", dir, dfi.Mode().Perm())
	}
	euid := uint32(os.Geteuid())
	if dst, ok := dfi.Sys().(*syscall.Stat_t); ok {
		if dst.Uid != euid && dst.Uid != 0 {
			return nil, fmt.Errorf("relay: refusing unix socket dir %s owned by uid %d (expected %d or root)", dir, dst.Uid, euid)
		}
	}

	// Acquire exclusive listener ownership lock before touching sockPath.
	lockPath := sockPath + ".lock"
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("relay: open unix socket lock %s: %w", lockPath, err)
	}
	cleanupLock := func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}
	lfi, err := lockFile.Stat()
	if err != nil {
		cleanupLock()
		return nil, fmt.Errorf("relay: stat unix socket lock %s: %w", lockPath, err)
	}
	if !lfi.Mode().IsRegular() {
		cleanupLock()
		return nil, fmt.Errorf("relay: unix socket lock %s is not a regular file", lockPath)
	}
	if lfi.Mode().Perm()&0o077 != 0 {
		cleanupLock()
		return nil, fmt.Errorf("relay: unix socket lock %s has permissive mode %04o; require 0600", lockPath, lfi.Mode().Perm())
	}
	if lst, ok := lfi.Sys().(*syscall.Stat_t); ok {
		if lst.Uid != euid {
			cleanupLock()
			return nil, fmt.Errorf("relay: unix socket lock %s owned by uid %d, expected %d", lockPath, lst.Uid, euid)
		}
		if lst.Nlink > 1 {
			cleanupLock()
			return nil, fmt.Errorf("relay: unix socket lock %s has unexpected hard links (%d)", lockPath, lst.Nlink)
		}
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		cleanupLock()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("relay: unix socket %s is already owned by an active listener", sockPath)
		}
		return nil, fmt.Errorf("relay: lock unix socket %s: %w", lockPath, err)
	}

	if fi, err := os.Lstat(sockPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			cleanupLock()
			return nil, fmt.Errorf("relay: refusing symlink at unix socket path %s", sockPath)
		}
		if fi.Mode()&os.ModeSocket == 0 {
			cleanupLock()
			return nil, fmt.Errorf("relay: refusing to overwrite non-socket file %s", sockPath)
		}
		probeConn, dialErr := net.DialTimeout("unix", sockPath, 200*time.Millisecond)
		if dialErr == nil {
			_ = probeConn.Close()
			cleanupLock()
			return nil, fmt.Errorf("relay: refusing to unlink active unix socket %s", sockPath)
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) && !errors.Is(dialErr, syscall.ENOENT) {
			cleanupLock()
			return nil, fmt.Errorf("relay: cannot confirm unix socket %s is stale: %w", sockPath, dialErr)
		}
		if err := os.Remove(sockPath); err != nil {
			cleanupLock()
			return nil, fmt.Errorf("relay: remove stale unix socket %s: %w", sockPath, err)
		}
	} else if !os.IsNotExist(err) {
		cleanupLock()
		return nil, fmt.Errorf("relay: lstat unix socket %s: %w", sockPath, err)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		cleanupLock()
		return nil, fmt.Errorf("relay: listen unix %s: %w", sockPath, err)
	}
	// OCL-R16-002: Disable implicit pathname deletion in net.UnixListener so
	// trustedEdgeUnixListener.Close() is the sole instance-checked authority.
	if uln, ok := ln.(*net.UnixListener); ok {
		uln.SetUnlinkOnClose(false)
	}
	if err := os.Chmod(sockPath, perm); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		cleanupLock()
		return nil, fmt.Errorf("relay: chmod unix socket %s: %w", sockPath, err)
	}
	// OCL-R17-001: Explicitly assign dedicated edge-access group ownership
	// (e.g. ocliv-edge) to both the runtime directory and the socket inode.
	if targetGID >= 0 {
		if err := os.Chown(dir, -1, targetGID); err != nil {
			_ = ln.Close()
			_ = os.Remove(sockPath)
			cleanupLock()
			return nil, fmt.Errorf("relay: chgrp unix socket dir %s to gid %d: %w", dir, targetGID, err)
		}
		if err := os.Chown(sockPath, -1, targetGID); err != nil {
			_ = ln.Close()
			_ = os.Remove(sockPath)
			cleanupLock()
			return nil, fmt.Errorf("relay: chgrp unix socket %s to gid %d: %w", sockPath, targetGID, err)
		}
	}
	sfi, err := os.Lstat(sockPath)
	if err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		cleanupLock()
		return nil, fmt.Errorf("relay: capture unix socket inode %s: %w", sockPath, err)
	}
	st, ok := sfi.Sys().(*syscall.Stat_t)
	if !ok || st.Ino == 0 {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		cleanupLock()
		return nil, fmt.Errorf("relay: unable to capture unix socket ownership inode for %s", sockPath)
	}
	return &trustedEdgeUnixListener{
		Listener: ln,
		sockPath: sockPath,
		lockFile: lockFile,
		dev:      uint64(st.Dev),
		ino:      uint64(st.Ino),
	}, nil
}
