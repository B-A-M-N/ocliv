package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditSEC009_LoadRejectsSymlinkPermissiveAndOversized(t *testing.T) {
	dir := t.TempDir()
	kp, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "agent.key")
	if err := kp.Save(keyPath); err != nil {
		t.Fatal(err)
	}
	// Normal load succeeds.
	if _, err := Load(keyPath); err != nil {
		t.Fatalf("valid key load failed: %v", err)
	}
	// Symlink fails closed.
	sym := filepath.Join(dir, "sym.key")
	if err := os.Symlink(keyPath, sym); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(sym); err == nil {
		t.Fatal("expected symlinked key to fail closed")
	}
	// Oversized key file fails closed.
	big := filepath.Join(dir, "big.key")
	if err := os.WriteFile(big, []byte(strings.Repeat("A", 512)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big); err == nil {
		t.Fatal("expected oversized key file to fail closed")
	}
	// Permissive mode fails closed.
	perm := filepath.Join(dir, "perm.key")
	if err := os.WriteFile(perm, []byte("AAAA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(perm); err == nil {
		t.Fatal("expected 0644 key file to fail closed")
	}
}
