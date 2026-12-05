package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/B-A-M-N/ocliv/internal/config"
)

type backendRepairFixture struct {
	store                   *config.ServiceStore
	rec                     config.ServiceRecord
	unitDir, exe, dropIn    string
	other                   string
	custom                  string
	restarts, reloads       int
	pid                     int
	failReload, failRestart bool
	onReload, onRestart     func()
}

func newBackendRepairFixture(t *testing.T) *backendRepairFixture {
	t.Helper()
	root := t.TempDir()
	t.Setenv("OCLIV_CONFIG_DIR", root)
	rec := config.ServiceRecord{
		Name: "repair-fixture", Profile: "default", Type: "mcp", BackendMode: config.BackendManaged,
		BackendExec: "/usr/bin/true", BackendArgs: []string{"exact", "two words"},
		BackendUnit: "ocliv-backend@repair-fixture.service", DesiredState: config.DesiredEnabled,
		LocalURL: "http://127.0.0.1:18750/mcp", ConfigGeneration: 2,
		PublicationID: "kept-route", PublicURL: "https://fixture.invalid/r/kept-route/mcp",
	}
	store := config.OpenServiceStore(root)
	if err := store.Put(rec); err != nil {
		t.Fatal(err)
	}
	rec, _, _ = store.Get(rec.Name)
	f := &backendRepairFixture{store: store, rec: rec, pid: 200, unitDir: root,
		exe: filepath.Join(root, "ocliv")}
	f.dropIn = filepath.Join(root, rec.BackendUnit+".d", backendRepairDropIn)
	f.other = filepath.Join(root, "ocliv-backend@unrelated.service.d", "90-operator.conf")
	if err := os.MkdirAll(filepath.Dir(f.other), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.other, []byte("[Service]\nNice=3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *backendRepairFixture) systemctl(args ...string) (string, error) {
	if args[0] == "daemon-reload" {
		f.reloads++
		if f.onReload != nil {
			f.onReload()
		}
		if f.failReload && f.reloads == 1 {
			return "", errors.New("reload failure")
		}
		return "", nil
	}
	if args[len(args)-1] != f.rec.BackendUnit {
		return "", errors.New("attempted operation on another unit")
	}
	switch args[0] {
	case "restart":
		f.restarts++
		f.pid++
		if f.onRestart != nil {
			f.onRestart()
		}
		if f.failRestart && f.restarts == 1 {
			return "", errors.New("restart result lost")
		}
		return "", nil
	case "is-active":
		return "active", nil
	case "is-enabled":
		return "enabled", nil
	case "show":
		switch args[2] {
		case "LoadState":
			if args[3] == "--value" {
				return "loaded", nil
			}
			path := "/bin/sh"
			argv := "/bin/sh -c exec $${OCLIV_BACKEND_EXEC} $${OCLIV_BACKEND_ARGS:-}"
			dropIns := f.custom
			if _, err := os.Stat(f.dropIn); err == nil {
				path = f.exe
				argv = f.exe + " service run-backend --name=${OCLIV_NAME} --profile=${OCLIV_PROFILE}"
				dropIns += " " + f.dropIn
			}
			return fmt.Sprintf("LoadState=loaded\nNeedDaemonReload=no\nFragmentPath=%s\nDropInPaths=%s\nExecStart={ path=%s ; argv[]=%s ; ignore_errors=no }\n",
				filepath.Join(f.unitDir, "ocliv-backend@.service"), strings.TrimSpace(dropIns), path, argv), nil
		case "MainPID":
			return fmt.Sprintf("MainPID=%d\nInvocationID=%032x\nJob=0\n", f.pid, f.pid), nil
		}
	}
	return "", fmt.Errorf("unexpected systemctl input %q", args)
}

func (f *backendRepairFixture) apply(ctx context.Context, allowProof bool) (backendRepairReport, error) {
	ops := serviceOps{systemctl: f.systemctl, probeLoc: func(string, time.Duration) error { return nil }}
	return applyBackendRepair(ctx, f.store, f.rec, f.unitDir, f.exe, ops,
		func(_ config.ServiceRecord, unit UnitInspection, _ serviceOps) bool {
			return allowProof && unit.MainPID != 200 && unit.HasVerifiedIdentity()
		})
}

func (f *backendRepairFixture) checkPreserved(t *testing.T) {
	t.Helper()
	rec, ok, err := f.store.Get(f.rec.Name)
	if err != nil || !ok || rec.PublicURL != f.rec.PublicURL || rec.PublicationID != f.rec.PublicationID ||
		strings.Join(rec.BackendArgs, "|") != strings.Join(f.rec.BackendArgs, "|") {
		t.Fatalf("backend arguments or permanent publication changed: %v", err)
	}
	data, err := os.ReadFile(f.other)
	if err != nil || string(data) != "[Service]\nNice=3\n" {
		t.Fatalf("unrelated override changed: %v", err)
	}
}

func TestBackendWrapperRepairAndIdempotentProof(t *testing.T) {
	f := newBackendRepairFixture(t)
	plan, _, err := backendRepairPlan(f.rec, f.unitDir, f.exe, serviceOps{systemctl: f.systemctl})
	if err != nil || plan.State != "legacy-shell" || f.restarts != 0 {
		t.Fatalf("read-only plan: %+v, %v", plan, err)
	}
	first, err := f.apply(context.Background(), true)
	if err != nil || first.State != "backend-repaired" || !first.RuntimeVerified || f.restarts != 1 {
		t.Fatalf("first repair: %+v, %v", first, err)
	}
	second, err := f.apply(context.Background(), true)
	if err != nil || second.State != "already-verified" || f.restarts != 1 {
		t.Fatalf("idempotent repair: %+v, %v", second, err)
	}
	f.checkPreserved(t)
}

func TestBackendRepairPreservesCustomExecStart(t *testing.T) {
	f := newBackendRepairFixture(t)
	f.custom = filepath.Join(f.unitDir, "10-operator.conf")
	if err := os.WriteFile(f.custom, []byte("[Service]\nExecStart=\nExecStart=/usr/bin/true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := f.apply(context.Background(), true)
	if err == nil || report.State != "operator-customized" || f.restarts != 0 || f.reloads != 0 {
		t.Fatalf("custom override was not preserved: %+v, %v", report, err)
	}
	f.checkPreserved(t)
}

func TestBackendRepairRollback(t *testing.T) {
	for _, failure := range []string{"reload", "restart", "interrupted", "stale-proof", "concurrent-generation"} {
		t.Run(failure, func(t *testing.T) {
			f := newBackendRepairFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch failure {
			case "reload":
				f.failReload = true
			case "restart":
				f.failRestart = true
			case "interrupted":
				f.onRestart = cancel
			case "stale-proof":
				var timeout context.CancelFunc
				ctx, timeout = context.WithTimeout(ctx, 300*time.Millisecond)
				defer timeout()
			case "concurrent-generation":
				f.onReload = func() {
					if f.reloads == 1 {
						_, err := f.store.UpdateCAS(f.rec.Name, f.rec.Revision, func(rec *config.ServiceRecord) error {
							rec.ConfigGeneration++
							return nil
						})
						if err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			report, err := f.apply(ctx, false)
			if err == nil || report.RecoveryState != "previous-unit-restored" {
				t.Fatalf("failed operation did not recover: %+v, %v", report, err)
			}
			if _, err := os.Lstat(f.dropIn); !os.IsNotExist(err) {
				t.Fatalf("repair drop-in remains: %v", err)
			}
			want := 2
			if failure == "reload" || failure == "concurrent-generation" {
				want = 0
			}
			if f.restarts != want {
				t.Fatalf("restarts=%d, want %d", f.restarts, want)
			}
			f.checkPreserved(t)
		})
	}
}

func TestProvisionRollsBackAndPreservesSharedTemplates(t *testing.T) {
	f := newBackendRepairFixture(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	unitDir, err := userSystemdDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(unitDir, "ocliv-backend@.service")
	original := "# operator-managed shared template\n"
	if err := os.WriteFile(shared, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	envPath, err := serviceEnvPath(f.rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic0600(envPath, "OCLIV_TYPE=original\n"); err != nil {
		t.Fatal(err)
	}
	ops := serviceOps{systemctl: func(args ...string) (string, error) {
		f.reloads++
		if f.reloads == 1 {
			return "", errors.New("reload failed")
		}
		return "", nil
	}}
	if err := provisionUserSupervisor(f.rec, ops); err == nil {
		t.Fatal("expected failed daemon reload")
	}
	if got, err := os.ReadFile(envPath); err != nil || string(got) != "OCLIV_TYPE=original\n" {
		t.Fatalf("original env file was not restored: %q, %v", got, err)
	}
	if got, err := os.ReadFile(shared); err != nil || string(got) != original {
		t.Fatalf("shared template changed: %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(unitDir, "ocliv-publisher@.service")); !os.IsNotExist(err) {
		t.Fatalf("new publisher template survived failed provision: %v", err)
	}
}

func TestBackendRepairDisposableSystemd(t *testing.T) {
	exe := os.Getenv("OCLIV_R34_SYSTEMD_TEST_BIN")
	if exe == "" {
		t.Skip("requires an explicitly provided Ocliv binary and disposable local user-systemd")
	}
	exe, err := filepath.Abs(exe)
	if err != nil || filepath.Base(exe) != "ocliv" {
		t.Fatal("expected an absolute path to the disposable ocliv binary")
	}
	root := t.TempDir()
	t.Setenv("OCLIV_CONFIG_DIR", root)
	unitDir, err := userSystemdDir()
	if err != nil {
		t.Fatal(err)
	}
	instance, err := os.MkdirTemp(root, "instance-")
	if err != nil {
		t.Fatal(err)
	}
	name := "r34-repair-" + filepath.Base(instance)
	unit := "ocliv-backend@" + name + ".service"
	// The fixture inherits the existing legacy template. Its env file and
	// instance drop-ins are unique, and are the only files this test writes.
	ops := defaultServiceOps()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(home, ".config", "ocliv", "service-"+name+".env")
	f, err := os.OpenFile(envFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = ops.systemctl("stop", "--", unit)
		_ = os.Remove(filepath.Join(unitDir, unit+".d", backendRepairDropIn))
		_ = os.Remove(filepath.Join(unitDir, unit+".d"))
		_ = os.Remove(envFile)
		_, _ = ops.systemctl("daemon-reload")
	})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	backendArgs := []string{"-m", "http.server", strconv.Itoa(port), "--bind", "127.0.0.1", "--directory", root}
	_, err = fmt.Fprintf(f, "OCLIV_NAME=%s\nOCLIV_PROFILE=default\nOCLIV_CONFIG_DIR=%s\nOCLIV_BACKEND_EXEC=/usr/bin/python3\nOCLIV_BACKEND_ARGS=%s\n",
		name, root, strings.Join(backendArgs, " "))
	if errors.Join(err, f.Close()) != nil {
		t.Fatal("failed to write disposable environment")
	}
	rec := config.ServiceRecord{
		Name: name, Profile: "default", Type: "mcp", BackendMode: config.BackendManaged, BackendExec: "/usr/bin/python3",
		BackendArgs: backendArgs, BackendUnit: unit, DesiredState: config.DesiredEnabled, ConfigGeneration: 2,
		LocalURL: fmt.Sprintf("http://127.0.0.1:%d/", port), PublicationID: "isolated-keep",
		PublicURL: "https://fixture.invalid/r/isolated-keep/mcp", Identity: &config.HostedServiceIdentity{ServiceID: "fixture-proof"},
	}
	store := config.OpenServiceStore(root)
	if err := store.Put(rec); err != nil {
		t.Fatal(err)
	}
	rec, _, _ = store.Get(rec.Name)
	if output, err := ops.systemctl("start", "--", unit); err != nil {
		t.Fatalf("start disposable unit: %v (%s)", err, output)
	}
	before := inspectUnit(unit, ops)
	if !before.HasVerifiedIdentity() || backendGenerationReady(rec, before, ops) {
		t.Fatal("the disposable legacy unit must run without positive generation proof")
	}
	report, err := applyBackendRepair(context.Background(), store, rec, unitDir, exe, ops, backendGenerationReady)
	if err != nil || !report.RuntimeVerified || report.State != "backend-repaired" {
		t.Fatalf("real service repair failed: %+v %v", report, err)
	}
	after := inspectUnit(unit, ops)
	if after.InvocationID == before.InvocationID || !backendGenerationReady(rec, after, ops) {
		t.Fatal("expected a new, ready backend invocation with genuine runtime proof")
	}
	fresh, _, err := store.Get(name)
	if err != nil || fresh.PublicationID != rec.PublicationID || fresh.PublicURL != rec.PublicURL ||
		strings.Join(fresh.BackendArgs, " ") != strings.Join(rec.BackendArgs, " ") {
		t.Fatal("disposable repair changed permanent service configuration")
	}
}
