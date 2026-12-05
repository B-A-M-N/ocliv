package secfile

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
)

func TestReadProtectedFileBoundaries(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "secret.tok")
	if err := WriteAtomic(good, []byte("top-secret\n"), 0o600); err != nil {
		t.Fatalf("WriteAtomic: %v", err)
	}
	got, err := ReadProtectedFile(good, 1024)
	if err != nil || string(got) != "top-secret\n" {
		t.Fatalf("ReadProtectedFile good = (%q, %v)", string(got), err)
	}

	// Symlink must be rejected by O_NOFOLLOW.
	link := filepath.Join(dir, "link.tok")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadProtectedFile(link, 1024); err == nil {
		t.Fatal("expected symlink to be rejected")
	}

	// Permissive mode (0644) must be rejected (explicit Chmod so umask 077 in
	// release builds does not mask 0644 down to 0600).
	wide := filepath.Join(dir, "wide.tok")
	if err := os.WriteFile(wide, []byte("bad"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wide, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadProtectedFile(wide, 1024); err == nil {
		t.Fatal("expected permissive mode 0644 to be rejected")
	}

	// Directory (non-regular file) must be rejected.
	if _, err := ReadProtectedFile(dir, 1024); err == nil {
		t.Fatal("expected directory to be rejected")
	}

	// Explicit owner mismatch must be rejected (no blanket exemption).
	wrongOwnerPol := OwnerOnlyPolicy(1024)
	wrongOwnerPol.ExpectedUID = uint32(os.Geteuid()) + 1
	if _, err := ReadProtectedFileWithPolicy(good, wrongOwnerPol); err == nil {
		t.Fatal("expected explicit owner mismatch to be rejected")
	}
}

func TestWithFileLockMutualExclusionAndHardening(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "op.lock")
	var active atomic.Int32
	var maxActive atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := WithFileLock(lockPath, func() error {
				cur := active.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				active.Add(-1)
				return nil
			}); err != nil {
				t.Errorf("WithFileLock: %v", err)
			}
		}()
	}
	wg.Wait()
	if maxActive.Load() != 1 {
		t.Fatalf("expected strict mutual exclusion (maxActive=1), got %d", maxActive.Load())
	}

	// Existing permissive lock file (0644) must be rejected (OCL-R15-004).
	permLock := filepath.Join(dir, "perm.lock")
	if err := os.WriteFile(permLock, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(permLock, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WithFileLock(permLock, func() error { return nil }); err == nil {
		t.Fatal("expected existing permissive lock file (0644) to be rejected")
	}

	// Non-regular lock file (FIFO) must be rejected (OCL-R15-004).
	fifoLock := filepath.Join(dir, "fifo.lock")
	if err := syscall.Mkfifo(fifoLock, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if err := WithFileLock(fifoLock, func() error { return nil }); err == nil {
		t.Fatal("expected FIFO lock path to be rejected")
	}

	// Hard-linked lock file must be rejected (OCL-R15-004).
	hlBase := filepath.Join(dir, "hl-base.lock")
	hlPeer := filepath.Join(dir, "hl-peer.lock")
	if err := os.WriteFile(hlBase, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hlBase, hlPeer); err != nil {
		t.Fatal(err)
	}
	if err := WithFileLock(hlBase, func() error { return nil }); err == nil {
		t.Fatal("expected hard-linked lock file to be rejected")
	}

	// World-writable parent directory must be rejected (OCL-R15-004).
	wwDir := filepath.Join(dir, "ww")
	if err := os.Mkdir(wwDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wwDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := WithFileLock(filepath.Join(wwDir, "op.lock"), func() error { return nil }); err == nil {
		t.Fatal("expected world-writable lock parent dir to be rejected")
	}

	// Symlinked parent directory must be rejected (OCL-R15-004).
	symDir := filepath.Join(dir, "symdir")
	if err := os.Symlink(dir, symDir); err != nil {
		t.Fatal(err)
	}
	if err := WithFileLock(filepath.Join(symDir, "op2.lock"), func() error { return nil }); err == nil {
		t.Fatal("expected symlinked lock parent dir to be rejected")
	}
}

func TestWriteAtomicPropagatesDirSyncDurabilityError(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "state.json")
	orig := syncDirFunc
	injected := errors.New("injected EIO on dir fsync")
	syncDirFunc = func(string) error { return injected }
	defer func() { syncDirFunc = orig }()

	err := WriteAtomic(dst, []byte(`{"ok":true}`), 0o600)
	if err == nil {
		t.Fatal("expected durability error when dir fsync fails")
	}
	if !IsDurabilityError(err) {
		t.Fatalf("expected IsDurabilityError(err)==true, got %T: %v", err, err)
	}
	if !errors.Is(err, injected) {
		t.Fatalf("expected wrapped injected error, got %v", err)
	}
	// The file itself was renamed into place before dir fsync failed.
	got, rerr := os.ReadFile(dst)
	if rerr != nil || string(got) != `{"ok":true}` {
		t.Fatalf("expected renamed file on disk, got (%q, %v)", string(got), rerr)
	}
}

func TestAuditR17_OCL008_WriteAtomicRetainedParentDirFDHardening(t *testing.T) {
	dir := t.TempDir()

	// 1. Symlinked parent directory must be rejected by WriteAtomic.
	symDir := filepath.Join(dir, "symdir")
	if err := os.Symlink(dir, symDir); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(filepath.Join(symDir, "out.json"), []byte("x"), 0o600); err == nil {
		t.Fatal("expected WriteAtomic to reject symlinked parent directory")
	}

	// 2. World-writable parent directory must be rejected by WriteAtomic.
	wwDir := filepath.Join(dir, "ww")
	if err := os.Mkdir(wwDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wwDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(filepath.Join(wwDir, "out.json"), []byte("x"), 0o600); err == nil {
		t.Fatal("expected WriteAtomic to reject world-writable parent directory")
	}

	// 3. Normal atomic write via retained parent dir FD preserves exact mode and content.
	dst := filepath.Join(dir, "atomic.dat")
	if err := WriteAtomic(dst, []byte("hello-fd-atomic"), 0o600); err != nil {
		t.Fatalf("WriteAtomic: %v", err)
	}
	fi, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %04o", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(dst)
	if err != nil || string(raw) != "hello-fd-atomic" {
		t.Fatalf("unexpected content (%q, %v)", string(raw), err)
	}
}
