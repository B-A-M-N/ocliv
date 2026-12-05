package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/B-A-M-N/ocliv/internal/apperr"
	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/secfile"
)

const backendRepairDropIn = "80-ocliv-backend-wrapper.conf"

type backendUnitCommand struct {
	kind     string
	path     string
	fragment string
	dropIns  []string
	argv     string
}

type backendRepairReport struct {
	Service             string `json:"service"`
	Unit                string `json:"unit"`
	State               string `json:"state"`
	Detail              string `json:"detail,omitempty"`
	DropIn              string `json:"drop_in,omitempty"`
	ProposedExecStart   string `json:"proposed_exec_start,omitempty"`
	Revision            int64  `json:"revision"`
	RestartAuthorized   bool   `json:"restart_authorized"`
	RuntimeVerified     bool   `json:"runtime_verified"`
	RecoveryState       string `json:"recovery_state,omitempty"`
	ObservedActiveState string `json:"observed_active_state,omitempty"`
}

func inspectBackendUnitCommand(unit string, ops serviceOps) (backendUnitCommand, error) {
	out, err := ops.systemctl("show", "-p", "LoadState", "-p", "NeedDaemonReload", "-p", "FragmentPath",
		"-p", "DropInPaths", "-p", "ExecStart", "--", unit)
	if err != nil {
		return backendUnitCommand{}, fmt.Errorf("inspect the effective backend unit: %w", err)
	}
	byKey := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			byKey[k] = v
		}
	}
	if byKey["LoadState"] != "loaded" || byKey["NeedDaemonReload"] != "no" {
		return backendUnitCommand{}, fmt.Errorf("backend unit is not cleanly loaded by the user manager")
	}
	command := byKey["ExecStart"]
	result := backendUnitCommand{kind: "operator-customized", fragment: byKey["FragmentPath"],
		dropIns: strings.Fields(byKey["DropInPaths"])}
	if strings.Count(command, "argv[]=") != 1 {
		return result, nil
	}
	for _, value := range strings.Split(command, " ; ") {
		if path, ok := strings.CutPrefix(value, "{ path="); ok {
			result.path = path
		}
		if args, ok := strings.CutPrefix(value, "argv[]="); ok {
			result.argv = args
		}
	}
	switch {
	case result.path == "/bin/sh" &&
		result.argv == "/bin/sh -c exec $${OCLIV_BACKEND_EXEC} $${OCLIV_BACKEND_ARGS:-}":
		result.kind = "legacy-shell"
	case filepath.IsAbs(result.path) && filepath.Base(result.path) == "ocliv" &&
		result.argv == result.path+" service run-backend --name=${OCLIV_NAME} --profile=${OCLIV_PROFILE}":
		result.kind = "managed-wrapper"
	}
	return result, nil
}

func backendDropInOverridesExecStart(path string) (bool, error) {
	raw, err := readManagedFile(path)
	if err != nil || !raw.exists {
		return false, errors.Join(err, fmt.Errorf("cannot inspect loaded drop-in %s", path))
	}
	section := ""
	for _, line := range strings.Split(string(raw.data), "\n") {
		field := strings.TrimSpace(line)
		if strings.HasPrefix(field, "[") && strings.HasSuffix(field, "]") {
			section = field
		}
		if key, _, ok := strings.Cut(field, "="); ok && section == "[Service]" && strings.TrimSpace(key) == "ExecStart" {
			return true, nil
		}
	}
	return false, nil
}

func backendRepairPlan(rec config.ServiceRecord, unitDir, exe string, ops serviceOps) (backendRepairReport, backendUnitCommand, error) {
	unit := rec.BackendUnit
	report := backendRepairReport{Service: rec.Name, Unit: unit, Revision: rec.Revision}
	if rec.BackendMode != config.BackendManaged || rec.BackendExec == "" ||
		!strings.HasPrefix(unit, "ocliv-backend@") || !strings.HasSuffix(unit, ".service") ||
		!validUnitComponent(strings.TrimSuffix(strings.TrimPrefix(unit, "ocliv-backend@"), ".service")) {
		report.State = "unsupported"
		report.Detail = "a managed Ocliv backend instance is required"
		return report, backendUnitCommand{}, nil
	}
	command, err := inspectBackendUnitCommand(unit, ops)
	if err != nil {
		return report, command, err
	}
	report.State = command.kind
	report.DropIn = filepath.Join(unitDir, unit+".d", backendRepairDropIn)
	report.ProposedExecStart = systemdQuoteArg(exe) + " service run-backend --name=${OCLIV_NAME} --profile=${OCLIV_PROFILE}"
	if command.kind == "operator-customized" {
		report.Detail = "effective ExecStart is not a recognized Ocliv template; inspect operator configuration"
		return report, command, nil
	}
	ownDropIn := false
	for _, dropIn := range command.dropIns {
		if dropIn == report.DropIn {
			ownDropIn = true
			continue
		}
		custom, rerr := backendDropInOverridesExecStart(dropIn)
		if rerr != nil {
			return report, command, rerr
		}
		if custom {
			report.State = "operator-customized"
			report.Detail = "an operator drop-in controls ExecStart"
			return report, command, nil
		}
	}
	if command.kind == "legacy-shell" {
		if command.fragment != filepath.Join(unitDir, "ocliv-backend@.service") || ownDropIn {
			report.State = "operator-customized"
			report.Detail = "legacy command is outside the managed template"
		} else {
			report.Detail = "the loaded shell command bypasses Ocliv backend generation evidence"
		}
	}
	return report, command, nil
}

func backendGenerationReady(rec config.ServiceRecord, unit UnitInspection, ops serviceOps) bool {
	if !unit.HasVerifiedIdentity() || unit.HasPendingTransition() {
		return false
	}
	digest, err := computeServiceConfigDigestStrict(rec, "")
	if err != nil || rec.Identity == nil || rec.Identity.ServiceID == "" {
		return false
	}
	evidence, verified := verifyRuntimeConfigEvidence(RuntimeEvidenceExpectation{
		Profile: rec.Profile, ServiceName: rec.Name, Role: runtimeRoleBackend, ServiceID: rec.Identity.ServiceID,
		ConfigDigest: digest, MainPID: unit.MainPID, InvocationID: unit.InvocationID, PublicationID: rec.PublicationID,
		ExecPath: rec.BackendExec,
	})
	return verified && evidence.SchemaVersion == currentEvidenceSchemaVersion && evidence.ConfigGeneration == rec.ConfigGeneration &&
		backendRepairListenerReady(rec, ops)
}

func backendRepairListenerReady(rec config.ServiceRecord, ops serviceOps) bool {
	target, _, err := localTargetFromURL(rec.LocalURL)
	return err == nil && ops.probeLoc != nil && ops.probeLoc(target, 500*time.Millisecond) == nil
}

func backendRepairCurrent(store *config.ServiceStore, rec config.ServiceRecord) bool {
	current, ok, err := store.Get(rec.Name)
	return err == nil && ok && current.Revision == rec.Revision && current.DesiredState == config.DesiredEnabled &&
		current.ConfigGeneration == rec.ConfigGeneration && current.BackendUnit == rec.BackendUnit &&
		current.PublicationID == rec.PublicationID && current.PublicURL == rec.PublicURL
}

func applyBackendRepair(ctx context.Context, store *config.ServiceStore, rec config.ServiceRecord, unitDir, exe string,
	ops serviceOps, ready func(config.ServiceRecord, UnitInspection, serviceOps) bool) (backendRepairReport, error) {
	var report backendRepairReport
	err := withServiceOperationLock(rec.Profile, rec.Name, func() error {
		return secfile.WithFileLock(filepath.Join(unitDir, ".ocliv-supervisor.lock"), func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			currentReport, original, err := backendRepairPlan(rec, unitDir, exe, ops)
			report = currentReport
			report.RestartAuthorized = true
			if err != nil {
				return err
			}
			if !backendRepairCurrent(store, rec) {
				return fmt.Errorf("backend repair was superseded or the service is disabled")
			}
			before := inspectUnit(rec.BackendUnit, ops)
			report.ObservedActiveState = before.ActiveState
			if report.State == "managed-wrapper" {
				report.RuntimeVerified = ready(rec, before, ops)
				if report.RuntimeVerified {
					report.State = "already-verified"
					return nil
				}
				return fmt.Errorf("managed wrapper is already configured but the current generation lacks proof; inspect the running unit")
			}
			if report.State != "legacy-shell" || !before.HasVerifiedIdentity() || before.HasPendingTransition() {
				return fmt.Errorf("backend repair requires a recognized, running legacy unit with no pending job")
			}
			first := managedFileTransaction{}
			content := "# Managed by ocliv service reconcile --repair-backend.\n[Service]\nExecStart=\nExecStart=" + report.ProposedExecStart + "\n"
			if err := first.add(report.DropIn, content, false); err != nil {
				return err
			}
			if first.edits[0].before.exists {
				return fmt.Errorf("instance repair file already exists; refusing to overwrite it")
			}
			if err := first.apply(); err != nil {
				return errors.Join(err, first.rollback())
			}
			restartAttempted := false
			rollback := func(cause error) error {
				report.RecoveryState = "recovery-required"
				restoreErr := first.rollback()
				_, reloadErr := ops.systemctl("daemon-reload")
				if restoreErr != nil || reloadErr != nil {
					return errors.Join(cause, restoreErr, reloadErr)
				}
				restored, restoreErr := inspectBackendUnitCommand(rec.BackendUnit, ops)
				if restoreErr != nil || restored.kind != original.kind || restored.argv != original.argv {
					return errors.Join(cause, restoreErr, fmt.Errorf("previous effective backend command was not restored"))
				}
				state := inspectUnit(rec.BackendUnit, ops)
				report.ObservedActiveState = state.ActiveState
				if restartAttempted && (!state.HasVerifiedIdentity() || state.HasPendingTransition() ||
					state.InvocationID != before.InvocationID || state.MainPID != before.MainPID) {
					if !backendRepairCurrent(store, rec) {
						return errors.Join(cause, fmt.Errorf("service changed; previous unit restored, live recovery requires inspection"))
					}
					if _, err := ops.systemctl("restart", "--", rec.BackendUnit); err != nil {
						return errors.Join(cause, fmt.Errorf("restore previous backend runtime: %w", err))
					}
					state = inspectUnit(rec.BackendUnit, ops)
					report.ObservedActiveState = state.ActiveState
					if !state.HasVerifiedIdentity() || state.HasPendingTransition() ||
						!backendRepairListenerReady(rec, ops) {
						return errors.Join(cause, fmt.Errorf("previous backend runtime could not be verified ready"))
					}
				}
				if !state.HasVerifiedIdentity() || state.HasPendingTransition() {
					return errors.Join(cause, fmt.Errorf("previous effective command restored but the backend runtime requires inspection"))
				}
				report.RecoveryState = "previous-unit-restored"
				return cause
			}
			if _, err := ops.systemctl("daemon-reload"); err != nil {
				return rollback(fmt.Errorf("reload backend drop-in: %w", err))
			}
			merged, err := inspectBackendUnitCommand(rec.BackendUnit, ops)
			if err != nil || merged.kind != "managed-wrapper" || merged.path != exe {
				return rollback(errors.Join(err, fmt.Errorf("merged backend command did not validate")))
			}
			if err := ctx.Err(); err != nil {
				return rollback(err)
			}
			if !backendRepairCurrent(store, rec) {
				return rollback(fmt.Errorf("service configuration changed before restart"))
			}
			restartAttempted = true
			if _, err := ops.systemctl("restart", "--", rec.BackendUnit); err != nil {
				return rollback(fmt.Errorf("restart managed backend: %w", err))
			}
			proofCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			ticker := time.NewTicker(250 * time.Millisecond)
			defer ticker.Stop()
			for {
				current := inspectUnit(rec.BackendUnit, ops)
				report.ObservedActiveState = current.ActiveState
				if !backendRepairCurrent(store, rec) {
					return rollback(fmt.Errorf("service configuration changed while waiting for proof"))
				}
				if current.InvocationID != before.InvocationID && ready(rec, current, ops) && proofCtx.Err() == nil {
					report.State = "backend-repaired"
					report.RuntimeVerified = true
					return nil
				}
				select {
				case <-proofCtx.Done():
					return rollback(fmt.Errorf("new backend did not produce current generation proof: %w", proofCtx.Err()))
				case <-ticker.C:
				}
			}
		})
	})
	return report, err
}

func cmdServiceBackendRepair(name string, args []string, ops serviceOps) int {
	restart, jsonOut := false, false
	var expectRevision int64
	for _, arg := range args {
		switch {
		case arg == "--repair-backend":
		case arg == "--restart-backend":
			restart = true
		case arg == "--json":
			jsonOut = true
		case strings.HasPrefix(arg, "--expect-revision="):
			value, err := strconv.ParseInt(strings.TrimPrefix(arg, "--expect-revision="), 10, 64)
			if err != nil || value <= 0 {
				fmt.Fprintln(os.Stderr, "provide a positive --expect-revision")
				return apperr.ExitCLIValidation
			}
			expectRevision = value
		default:
			fmt.Fprintln(os.Stderr, "unknown backend repair option: "+arg)
			return apperr.ExitCLIValidation
		}
	}
	store, err := openServices()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	rec, ok, err := store.Get(name)
	if err != nil || !ok {
		fmt.Fprintln(os.Stderr, "backend service not found")
		return apperr.ExitCLIValidation
	}
	unitDir, err := userSystemdDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	exe := filepath.Join(home, ".local", "share", "ocliv", "bin", "ocliv")
	var report backendRepairReport
	if restart {
		if expectRevision != rec.Revision || expectRevision <= 0 {
			fmt.Fprintln(os.Stderr, "--restart-backend requires the unchanged revision from the repair plan")
			return apperr.ExitCLIValidation
		}
		digest, herr := fileSHA256(exe)
		if herr != nil || validatePinnedRuntime(exe, digest) != nil {
			fmt.Fprintln(os.Stderr, "a valid installed managed runtime is required before backend repair")
			return apperr.ExitCLIValidation
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		report, err = applyBackendRepair(ctx, store, rec, unitDir, exe, ops, backendGenerationReady)
	} else {
		report, _, err = backendRepairPlan(rec, unitDir, exe, ops)
	}
	if jsonOut {
		raw, _ := json.MarshalIndent(report, "", "  ")
		fmt.Println(string(raw))
	} else {
		fmt.Printf("%s: %s (revision %d) %s\n", name, report.State, report.Revision, report.Detail)
		if report.State == "legacy-shell" {
			fmt.Printf("%s\nExecStart=%s\n", report.DropIn, report.ProposedExecStart)
		}
		if report.RecoveryState != "" {
			fmt.Printf("recovery=%s backend=%s\n", report.RecoveryState, report.ObservedActiveState)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	return apperr.ExitOK
}
