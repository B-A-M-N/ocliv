// Package secfile provides the single canonical secure-file and exclusive
// operation-lock primitives shared across Ocliv (SEC-002, OCL-R15-003/004).
package secfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// FilePolicy defines explicit ownership, mode, size, and parent-directory
// requirements for secure file reads and lock descriptors (OCL-R15-003/004).
// There is no blanket root exemption: privileged callers must opt in explicitly
// via AllowRootOwner / AllowSudoUIDOwner or RequireOwner=false.
type FilePolicy struct {
	ExpectedUID            uint32
	AllowedMode            os.FileMode // permitted bits; 0 defaults to 0600 (forbids group/other)
	MaxBytes               int64
	RequireOwner           bool
	AllowRootOwner         bool
	AllowSudoUIDOwner      bool
	RejectHardLinks        bool
	VerifyParentDir        bool
	RejectGroupWritableDir bool // when true, rejects ANY group-writable (0020) parent dir
}

// OwnerOnlyPolicy returns the strict default policy for private keys, tokens,
// bearer credentials, and runtime evidence: regular file, mode <= 0600, owned
// by the current effective UID (even when running as root).
func OwnerOnlyPolicy(maxBytes int64) FilePolicy {
	return FilePolicy{
		ExpectedUID:  uint32(os.Geteuid()),
		AllowedMode:  0o600,
		MaxBytes:     maxBytes,
		RequireOwner: true,
	}
}

// PrivilegedSetupSecretPolicy returns the explicit policy for privileged setup
// commands reading an operator-provided credential file: regular file, mode <=
// 0600, owned by euid, root (uid 0), or SUDO_UID when invoked under sudo.
func PrivilegedSetupSecretPolicy(maxBytes int64) FilePolicy {
	return FilePolicy{
		ExpectedUID:       uint32(os.Geteuid()),
		AllowedMode:       0o600,
		MaxBytes:          maxBytes,
		RequireOwner:      true,
		AllowRootOwner:    true,
		AllowSudoUIDOwner: true,
	}
}

// LockPolicy returns the strict policy for exclusive operation lock files:
// regular file, mode <= 0600, owned by euid, single hard link, and protected
// non-symlink parent directory.
func LockPolicy() FilePolicy {
	return FilePolicy{
		ExpectedUID:     uint32(os.Geteuid()),
		AllowedMode:     0o600,
		RequireOwner:    true,
		RejectHardLinks: true,
		VerifyParentDir: true,
	}
}

// DurabilityError indicates that WriteAtomic atomically renamed the target
// file into place, but failed to durably synchronize the parent directory
// (OCL-R15-004). Callers must not treat this as a fully durable commit.
type DurabilityError struct {
	Path string
	Err  error
}

func (e *DurabilityError) Error() string {
	return fmt.Sprintf("secfile: renamed %s but directory fsync failed (durability unconfirmed): %v", e.Path, e.Err)
}

func (e *DurabilityError) Unwrap() error { return e.Err }

// IsDurabilityError reports whether err represents a post-rename directory
// synchronization failure from WriteAtomic.
func IsDurabilityError(err error) bool {
	var de *DurabilityError
	return errors.As(err, &de)
}

var syncDirFunc func(string) error

func syncDirFD(dirFD int, dir string) error {
	if syncDirFunc != nil {
		return syncDirFunc(dir)
	}
	return syscall.Fsync(dirFD)
}

func unlinkat(dirFD int, name string) error {
	return unix.Unlinkat(dirFD, name, 0)
}

func renameat(oldDirFD int, oldName string, newDirFD int, newName string) error {
	return unix.Renameat(oldDirFD, oldName, newDirFD, newName)
}

func createTempAt(dirFD int, dir string, perm os.FileMode) (*os.File, string, error) {
	var rnd [8]byte
	for attempt := 0; attempt < 32; attempt++ {
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, "", err
		}
		name := ".ocliv-tmp-" + hex.EncodeToString(rnd[:])
		fd, err := syscall.Openat(dirFD, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(perm&0o777))
		if errors.Is(err, syscall.EEXIST) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return os.NewFile(uintptr(fd), filepath.Join(dir, name)), name, nil
	}
	return nil, "", fmt.Errorf("secfile: exhausted temp file attempts in %s", dir)
}

func checkOwnerPolicy(path string, uid uint32, pol FilePolicy) error {
	if !pol.RequireOwner {
		return nil
	}
	if uid == pol.ExpectedUID {
		return nil
	}
	if pol.AllowRootOwner && uid == 0 {
		return nil
	}
	if pol.AllowSudoUIDOwner && os.Geteuid() == 0 {
		if raw := strings.TrimSpace(os.Getenv("SUDO_UID")); raw != "" {
			if suid, err := strconv.ParseUint(raw, 10, 32); err == nil && uid == uint32(suid) {
				return nil
			}
		}
	}
	return fmt.Errorf("secfile: %s is owned by uid %d, expected %d", path, uid, pol.ExpectedUID)
}

// openVerifiedParentDir opens the immediate parent directory of path with
// O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC and validates its type, permissions, and
// ownership on the opened FD (eliminating pathname TOCTOU, OCL-R16-005).
func openVerifiedParentDir(path string, pol FilePolicy) (int, error) {
	dir := filepath.Dir(path)
	dirFD, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("secfile: open parent dir %s: %w", dir, err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(dirFD, &st); err != nil {
		_ = syscall.Close(dirFD)
		return -1, fmt.Errorf("secfile: fstat parent dir %s: %w", dir, err)
	}
	perm := os.FileMode(st.Mode) & 0o777
	if perm&0o002 != 0 {
		_ = syscall.Close(dirFD)
		return -1, fmt.Errorf("secfile: parent dir %s is world-writable (mode %04o)", dir, perm)
	}
	if perm&0o020 != 0 {
		if pol.RejectGroupWritableDir || st.Gid != uint32(os.Getegid()) {
			_ = syscall.Close(dirFD)
			return -1, fmt.Errorf("secfile: parent dir %s is group-writable (mode %04o, gid %d)", dir, perm, st.Gid)
		}
	}
	parentPol := pol
	parentPol.AllowRootOwner = true
	if err := checkOwnerPolicy(dir, st.Uid, parentPol); err != nil {
		_ = syscall.Close(dirFD)
		return -1, err
	}
	return dirFD, nil
}

func verifyParentDirectory(path string, pol FilePolicy) error {
	dirFD, err := openVerifiedParentDir(path, pol)
	if err != nil {
		return err
	}
	return syscall.Close(dirFD)
}

func verifyFileInfo(path string, fi os.FileInfo, pol FilePolicy) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("secfile: %s is not a regular file", path)
	}
	allowed := pol.AllowedMode
	if allowed == 0 {
		allowed = 0o600
	}
	forbidden := (^allowed) & 0o777
	if fi.Mode().Perm()&forbidden != 0 {
		return fmt.Errorf("secfile: %s has permissive mode %04o; allowed %04o", path, fi.Mode().Perm(), allowed)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if err := checkOwnerPolicy(path, st.Uid, pol); err != nil {
			return err
		}
		if pol.RejectHardLinks && st.Nlink > 1 {
			return fmt.Errorf("secfile: %s has unexpected hard links (%d)", path, st.Nlink)
		}
	}
	return nil
}

// ReadProtectedFile loads a secret or protected configuration file via a single
// O_NOFOLLOW file descriptor using the strict OwnerOnlyPolicy (SEC-002).
func ReadProtectedFile(path string, maxBytes int64) ([]byte, error) {
	return ReadProtectedFileWithPolicy(path, OwnerOnlyPolicy(maxBytes))
}

// ReadProtectedFileWithPolicy opens path once with O_NOFOLLOW and O_NONBLOCK,
// validates regular-file type, mode, explicit ownership policy, and optional
// hard-link / parent-directory invariants before reading at most pol.MaxBytes.
func ReadProtectedFileWithPolicy(path string, pol FilePolicy) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("secfile: path is empty")
	}
	maxBytes := pol.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 64 * 1024
	}
	var f *os.File
	if pol.VerifyParentDir {
		dirFD, derr := openVerifiedParentDir(path, pol)
		if derr != nil {
			return nil, derr
		}
		fd, oerr := syscall.Openat(dirFD, filepath.Base(path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		_ = syscall.Close(dirFD)
		if oerr != nil {
			return nil, fmt.Errorf("secfile: open %s: %w", path, oerr)
		}
		f = os.NewFile(uintptr(fd), path)
	} else {
		var oerr error
		f, oerr = os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if oerr != nil {
			return nil, fmt.Errorf("secfile: open %s: %w", path, oerr)
		}
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("secfile: stat %s: %w", path, err)
	}
	if err := verifyFileInfo(path, fi, pol); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("secfile: read %s: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("secfile: %s exceeds maximum size (%d bytes)", path, maxBytes)
	}
	return data, nil
}

// WriteAtomic writes data to a sibling temp file with perm, fsyncs the file,
// atomically renames it into place, and durably fsyncs the parent directory.
// It opens and verifies the parent directory FD once and performs temp-file
// creation, unlink cleanup, rename, and directory fsync relative to that FD
// (OCL-R15-004, OCL-R17-008). If directory fsync fails after the rename
// succeeded, it returns a *DurabilityError so callers can distinguish a
// post-rename durability gap from a fully durable commit.
func WriteAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("secfile: mkdir %s: %w", dir, err)
	}
	dirFD, err := openVerifiedParentDir(path, FilePolicy{
		ExpectedUID:  uint32(os.Geteuid()),
		RequireOwner: true,
	})
	if err != nil {
		return err
	}
	defer syscall.Close(dirFD)

	tmp, tmpName, err := createTempAt(dirFD, dir, perm)
	if err != nil {
		return fmt.Errorf("secfile: create temp in %s: %w", dir, err)
	}
	tmpPath := filepath.Join(dir, tmpName)
	cleanup := func() { _ = unlinkat(dirFD, tmpName) }
	if err := syscall.Fchmod(int(tmp.Fd()), uint32(perm&0o777)); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("secfile: chmod %s: %w", tmpPath, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("secfile: write %s: %w", tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("secfile: fsync %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("secfile: close %s: %w", tmpPath, err)
	}
	if err := renameat(dirFD, tmpName, dirFD, base); err != nil {
		cleanup()
		return fmt.Errorf("secfile: rename %s -> %s: %w", tmpPath, path, err)
	}
	if err := syncDirFD(dirFD, dir); err != nil {
		return &DurabilityError{Path: path, Err: err}
	}
	return nil
}

// AcquireFileLock opens lockPath with O_NOFOLLOW, verifies regular-file type,
// restrictive permissions, ownership, hard-link count, and parent directory
// security according to pol, acquires an exclusive flock, and returns an unlock
// callback.
func AcquireFileLock(lockPath string, pol FilePolicy) (func(), error) {
	if lockPath == "" {
		return nil, fmt.Errorf("secfile: lock path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("secfile: mkdir lock dir: %w", err)
	}
	var f *os.File
	if pol.VerifyParentDir {
		dirFD, derr := openVerifiedParentDir(lockPath, pol)
		if derr != nil {
			return nil, derr
		}
		fd, oerr := syscall.Openat(dirFD, filepath.Base(lockPath), syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
		_ = syscall.Close(dirFD)
		if oerr != nil {
			return nil, fmt.Errorf("secfile: open lock %s: %w", lockPath, oerr)
		}
		f = os.NewFile(uintptr(fd), lockPath)
	} else {
		var oerr error
		f, oerr = os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
		if oerr != nil {
			return nil, fmt.Errorf("secfile: open lock %s: %w", lockPath, oerr)
		}
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("secfile: stat lock %s: %w", lockPath, err)
	}
	if err := verifyFileInfo(lockPath, fi, pol); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("secfile: acquire lock %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// WithFileLock acquires an exclusive advisory flock on lockPath using the
// strict LockPolicy, executes fn, and releases the lock (SEC-002).
func WithFileLock(lockPath string, fn func() error) error {
	return WithFileLockWithPolicy(lockPath, LockPolicy(), fn)
}

// WithFileLockWithPolicy acquires an exclusive advisory flock on lockPath
// validated against pol, executes fn, and releases the lock.
func WithFileLockWithPolicy(lockPath string, pol FilePolicy, fn func() error) error {
	unlock, err := AcquireFileLock(lockPath, pol)
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}
