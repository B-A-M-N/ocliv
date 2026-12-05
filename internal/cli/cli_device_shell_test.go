package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	pkginstall "github.com/B-A-M-N/ocliv/packaging/install"
)

// OCL-RR-001: Execute the generated SSH login command in real POSIX shells
// (/bin/sh and bash) across PATH, ~/.local/bin, multiple candidates, and
// missing-binary environments — proving no &&/|| precedence concatenation bug.
func TestAuditRR001_SSHLoginCommandRealShellExecution(t *testing.T) {
	shells := []string{"/bin/sh"}
	if bashPath, err := exec.LookPath("bash"); err == nil {
		shells = append(shells, bashPath)
	}

	makeStub := func(t *testing.T, dir, label string) string {
		t.Helper()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "ocliv")
		script := "#!/bin/sh\nprintf '%s|%s\\n' " + shellQuote(label) + " \"$*\"\n"
		if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}

	cmdStr := buildSSHLoginCommand("https://relay.example.test", "work")

	for _, sh := range shells {
		t.Run(filepath.Base(sh)+"/both_PATH_and_home_local_bin", func(t *testing.T) {
			home := t.TempDir()
			pathDir := t.TempDir()
			makeStub(t, pathDir, "from-path")
			makeStub(t, filepath.Join(home, ".local", "bin"), "from-home-local")

			cmd := exec.Command(sh, "-c", cmdStr)
			cmd.Env = []string{"HOME=" + home, "PATH=" + pathDir + ":/usr/bin:/bin"}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s failed: %v\nout=%s", sh, err, string(out))
			}
			got := strings.TrimSpace(string(out))
			want := "from-path|login --relay https://relay.example.test --code-file - --profile work"
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		})

		t.Run(filepath.Base(sh)+"/home_local_bin_only", func(t *testing.T) {
			home := t.TempDir()
			emptyPath := t.TempDir()
			makeStub(t, filepath.Join(home, ".local", "bin"), "from-home-local")

			cmd := exec.Command(sh, "-c", cmdStr)
			cmd.Env = []string{"HOME=" + home, "PATH=" + emptyPath + ":/usr/bin:/bin"}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s failed: %v\nout=%s", sh, err, string(out))
			}
			got := strings.TrimSpace(string(out))
			want := "from-home-local|login --relay https://relay.example.test --code-file - --profile work"
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		})

		t.Run(filepath.Base(sh)+"/missing_binary_exits_127", func(t *testing.T) {
			home := t.TempDir()
			emptyPath := t.TempDir()
			// Only run missing test when /usr/local/bin/ocliv is absent on this host.
			if _, err := os.Stat("/usr/local/bin/ocliv"); err == nil {
				t.Skip("/usr/local/bin/ocliv exists on host")
			}
			cmd := exec.Command(sh, "-c", cmdStr)
			cmd.Env = []string{"HOME=" + home, "PATH=" + emptyPath + ":/usr/bin:/bin"}
			err := cmd.Run()
			if err == nil {
				t.Fatal("expected exit 127 when ocliv is not installed")
			}
			if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 127 {
				t.Fatalf("expected exit code 127, got %v", err)
			}
		})
	}
}

// OCL-R3-001: Prove that the exact embedded ClientBootstrapScript bytes
// streamed through buildSSHInstallCommand accept `--relay <url> --yes` under
// real /bin/sh without fetching any external script or failing argument parsing.
func TestAuditR3001_EmbeddedBootstrapExecutesWithRelayAndYes(t *testing.T) {
	if len(pkginstall.ClientBootstrapScript) == 0 {
		t.Fatal("embedded ClientBootstrapScript is empty")
	}
	// Pass an invalid non-HTTPS URL so the script parses --relay and --yes,
	// reaches URL validation, and exits cleanly offline without touching network.
	cmdStr := buildSSHInstallCommand("http://example.invalid")
	cmd := exec.Command("/bin/sh", "-c", cmdStr)
	cmd.Stdin = bytes.NewReader(pkginstall.ClientBootstrapScript)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-HTTPS URL to be rejected, got success: %s", string(out))
	}
	if !strings.Contains(string(out), "literal loopback authority") {
		t.Fatalf("expected embedded script to parse --relay/--yes and reject non-loopback HTTP URL, got: %s", string(out))
	}
}
