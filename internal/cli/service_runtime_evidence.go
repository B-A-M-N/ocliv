package cli

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/B-A-M-N/ocliv/internal/config"
	"github.com/B-A-M-N/ocliv/internal/secfile"
)

const (
	runtimeRolePublisher         = "publisher"
	runtimeRoleBackend           = "backend"
	currentEvidenceSchemaVersion = 2
)

// RuntimeConfigEvidence is written by the actual running publisher or managed
// backend process after it loads and validates its service configuration, and
// read by inspectServiceStatus to independently verify which configuration
// generation and digest the live runtime loaded (OCL-R6-001..003, OCL-R10-007,
// OCL-R11-011..013).
type RuntimeConfigEvidence struct {
	SchemaVersion             int    `json:"schema_version,omitempty"`
	ServiceID                 string `json:"service_id,omitempty"`
	ServiceName               string `json:"service_name"`
	Profile                   string `json:"profile,omitempty"`
	Role                      string `json:"role"`
	PublicationID             string `json:"publication_id,omitempty"`
	ConfigGeneration          int64  `json:"config_generation"`
	ConfigDigest              string `json:"config_digest"`
	EnvDigest                 string `json:"env_digest,omitempty"`
	ExecPath                  string `json:"exec_path,omitempty"`
	PID                       int    `json:"pid"`
	ProcessStartID            string `json:"process_start_id"`
	ChildPID                  int    `json:"child_pid,omitempty"`
	ChildStartID              string `json:"child_start_id,omitempty"`
	InvocationID              string `json:"invocation_id,omitempty"`
	LoadedKeyID               string `json:"loaded_key_id,omitempty"`
	AuthenticatedSessionKeyID string `json:"authenticated_session_key_id,omitempty"`
	SessionID                 string `json:"session_id,omitempty"`
	SessionGeneration         uint64 `json:"session_generation,omitempty"`
	AttachmentConfirmedAt     string `json:"attachment_confirmed_at,omitempty"`
	RuntimeInstance           string `json:"runtime_instance"`
	ObservedAt                string `json:"observed_at"`
}

// RuntimeEvidenceOptions binds verified execution context (resolved env
// commitment, spawned child identity, executable path, active publication ID,
// locally loaded key vs confirmed relay session key) directly from the
// single-read resolved execution specification without storing raw secret
// values (OCL-R10-007, OCL-R11-011..013, OCL-R15-012, OCL-R16-011).
type RuntimeEvidenceOptions struct {
	PublicationID             string
	EnvDigest                 string
	ExecPath                  string
	ChildPID                  int
	ChildStartID              string
	ConfigDigest              string
	LoadedKeyID               string
	AuthenticatedSessionKeyID string
	SessionID                 string
	SessionGeneration         uint64
	AttachmentConfirmedAt     string
}

// computeEnvCommitment returns a domain-separated keyed HMAC-SHA256 commitment
// over raw env-file bytes scoped to (profile, serviceID, serviceName). Using a
// keyed commitment prevents leaking an unkeyed SHA-256 of guessable secret
// values into evidence receipts (OCL-R11-012).
func computeEnvCommitment(profile, serviceID, serviceName string, raw []byte) string {
	keyMaterial := "ocliv-env-commitment-v1:" + profile + ":" + serviceID + ":" + serviceName
	mac := hmac.New(sha256.New, []byte(keyMaterial))
	_, _ = mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil))
}

// readProtectedEnvFileBytes opens a required env file ONCE with O_NOFOLLOW and
// O_NONBLOCK, validating regular-file type, 0600 permissions, owner UID, and
// bounded size via secfile (OCL-R11-012, SEC-002).
func readProtectedEnvFileBytes(path string) ([]byte, error) {
	const maxBackendEnvBytes = 1 << 20 // 1 MiB cap
	raw, err := secfile.ReadProtectedFile(path, maxBackendEnvBytes)
	if err != nil {
		return nil, fmt.Errorf("backend env-file %s: %w", path, err)
	}
	return raw, nil
}

// computeServiceConfigDigestWithEnv computes a deterministic SHA-256 hex digest
// over the runtime-effective configuration fields of rec using an already
// resolved envCommitment when available (avoiding duplicate file reads,
// OCL-R11-012). When BackendEnvFile is configured and unreadable, it returns an
// explicit error so unreadable required env files are never accepted as valid.
func computeServiceConfigDigestStrict(rec config.ServiceRecord, resolvedEnvCommitment string) (string, error) {
	envDigest := resolvedEnvCommitment
	if rec.BackendEnvFile != "" && envDigest == "" {
		raw, err := readProtectedEnvFileBytes(rec.BackendEnvFile)
		if err != nil {
			return "", err
		}
		svcID := ""
		if rec.Identity != nil {
			svcID = rec.Identity.ServiceID
		}
		envDigest = computeEnvCommitment(rec.Profile, svcID, rec.Name, raw)
	}
	execReal := rec.BackendExec
	if execReal != "" {
		if resolved, err := filepath.EvalSymlinks(execReal); err == nil && resolved != "" {
			execReal = resolved
		}
	}
	payload := struct {
		Type            string   `json:"type"`
		LocalURL        string   `json:"local_url"`
		StdioCmd        []string `json:"stdio_cmd"`
		StdioDir        string   `json:"stdio_dir"`
		StdioEnv        []string `json:"stdio_env"`
		Auth            string   `json:"auth"`
		RelayURL        string   `json:"relay_url"`
		BackendMode     string   `json:"backend_mode"`
		BackendExec     string   `json:"backend_exec"`
		BackendExecReal string   `json:"backend_exec_real,omitempty"`
		BackendArgs     []string `json:"backend_args"`
		BackendWorkDir  string   `json:"backend_workdir"`
		BackendEnvFile  string   `json:"backend_env_file"`
		BackendEnvHash  string   `json:"backend_env_hash,omitempty"`
	}{
		Type:            rec.Type,
		LocalURL:        rec.LocalURL,
		StdioCmd:        rec.StdioCmd,
		StdioDir:        rec.StdioDir,
		StdioEnv:        rec.StdioEnv,
		Auth:            rec.Auth,
		RelayURL:        rec.RelayURL,
		BackendMode:     rec.BackendMode,
		BackendExec:     rec.BackendExec,
		BackendExecReal: execReal,
		BackendArgs:     rec.BackendArgs,
		BackendWorkDir:  rec.BackendWorkDir,
		BackendEnvFile:  rec.BackendEnvFile,
		BackendEnvHash:  envDigest,
	}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// computeServiceConfigDigest returns the effective configuration digest, or
// empty string (which fails closed on inspection) if a required env-file is
// unreadable (OCL-R11-012).
func computeServiceConfigDigest(rec config.ServiceRecord) string {
	d, err := computeServiceConfigDigestStrict(rec, "")
	if err != nil {
		return ""
	}
	return d
}

func mintRuntimeInstanceID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "rti-" + hex.EncodeToString(raw[:]), nil
}

// readProcessStartID reads field 22 (starttime in clock ticks since boot) from
// /proc/<pid>/stat on Linux. Combined with PID, this defeats PID reuse
// (OCL-R6-001).
func readProcessStartID(pid int) (string, error) {
	if pid <= 0 {
		return "", fmt.Errorf("invalid pid %d", pid)
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", err
	}
	s := string(raw)
	closeParen := strings.LastIndexByte(s, ')')
	if closeParen < 0 || closeParen+2 >= len(s) {
		return "", fmt.Errorf("malformed /proc/%d/stat", pid)
	}
	fields := strings.Fields(s[closeParen+2:])
	// Field 3 (state) is fields[0], so field 22 (starttime) is fields[19].
	if len(fields) < 20 {
		return "", fmt.Errorf("truncated /proc/%d/stat", pid)
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return "", fmt.Errorf("invalid starttime in /proc/%d/stat: %w", pid, err)
	}
	return fields[19], nil
}

func runtimeDirForProfile(profile string) (string, error) {
	if profile == "" {
		profile = config.ActiveProfile()
	}
	dir, err := config.DataDirForProfile(profile)
	if err != nil {
		return "", err
	}
	rtDir := filepath.Join(dir, "runtime")
	if err := os.MkdirAll(rtDir, 0o700); err != nil {
		return "", err
	}
	return rtDir, nil
}

func runtimeEvidencePath(profile, name, role string) (string, error) {
	if role == "" {
		role = runtimeRolePublisher
	}
	dir, err := runtimeDirForProfile(profile)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name+"."+role+".json"), nil
}

// withServiceFlock acquires an exclusive per-service flock under runtime/ via
// secfile.WithFileLock (SEC-002).
func withServiceFlock(profile, name, suffix string, fn func() error) error {
	dir, err := runtimeDirForProfile(profile)
	if err != nil {
		return err
	}
	lockPath := filepath.Join(dir, name+"."+suffix+".lock")
	return secfile.WithFileLock(lockPath, fn)
}

// writeRuntimeConfigEvidence atomically persists the loaded configuration
// evidence for a live publisher or managed backend process under a per-service
// flock with owner-only 0600 permissions, returning the unique RuntimeInstance
// token required for ownership-safe cleanup (OCL-R6-001, OCL-R6-002).
func writeRuntimeConfigEvidence(profile string, rec config.ServiceRecord, role string) (string, error) {
	return writeRuntimeConfigEvidenceWithOpts(profile, rec, role, RuntimeEvidenceOptions{
		PublicationID: rec.PublicationID,
		ExecPath:      rec.BackendExec,
	})
}

func writeRuntimeConfigEvidenceWithOpts(profile string, rec config.ServiceRecord, role string, opts RuntimeEvidenceOptions) (string, error) {
	if role == "" {
		role = runtimeRolePublisher
	}
	p, err := runtimeEvidencePath(profile, rec.Name, role)
	if err != nil {
		return "", err
	}
	instID, err := mintRuntimeInstanceID()
	if err != nil {
		return "", err
	}
	pid := os.Getpid()
	startID, err := readProcessStartID(pid)
	if err != nil {
		return "", fmt.Errorf("read process start identity: %w", err)
	}
	svcID := ""
	if rec.Identity != nil {
		svcID = rec.Identity.ServiceID
	}
	gen := rec.ConfigGeneration
	if gen <= 0 {
		gen = 1
	}
	pubID := opts.PublicationID
	if pubID == "" {
		pubID = rec.PublicationID
	}
	cfgDigest := opts.ConfigDigest
	if cfgDigest == "" {
		d, derr := computeServiceConfigDigestStrict(rec, opts.EnvDigest)
		if derr != nil {
			return "", fmt.Errorf("compute service config digest: %w", derr)
		}
		cfgDigest = d
	}
	schemaVer := currentEvidenceSchemaVersion
	if role == runtimeRoleBackend && opts.ChildPID <= 0 {
		// Explicit legacy/synthetic schema marker when no child process was
		// spawned (e.g. unit test simulation); real cmdServiceRunBackend always
		// records ChildPID+ChildStartID at SchemaVersion=2 (OCL-R11-011).
		schemaVer = 1
	}
	ev := RuntimeConfigEvidence{
		SchemaVersion:             schemaVer,
		ServiceID:                 svcID,
		ServiceName:               rec.Name,
		Profile:                   profile,
		Role:                      role,
		PublicationID:             pubID,
		ConfigGeneration:          gen,
		ConfigDigest:              cfgDigest,
		EnvDigest:                 opts.EnvDigest,
		ExecPath:                  opts.ExecPath,
		PID:                       pid,
		ProcessStartID:            startID,
		ChildPID:                  opts.ChildPID,
		ChildStartID:              opts.ChildStartID,
		InvocationID:              strings.TrimSpace(os.Getenv("INVOCATION_ID")),
		LoadedKeyID:               strings.TrimSpace(opts.LoadedKeyID),
		AuthenticatedSessionKeyID: strings.TrimSpace(opts.AuthenticatedSessionKeyID),
		SessionID:                 strings.TrimSpace(opts.SessionID),
		SessionGeneration:         opts.SessionGeneration,
		AttachmentConfirmedAt:     strings.TrimSpace(opts.AttachmentConfirmedAt),
		RuntimeInstance:           instID,
		ObservedAt:                time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return "", err
	}
	err = withServiceFlock(profile, rec.Name, "evidence", func() error {
		dir := filepath.Dir(p)
		tmp, err := os.CreateTemp(dir, ".rt-*")
		if err != nil {
			return err
		}
		tmpName := tmp.Name()
		defer os.Remove(tmpName)
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return err
		}
		if _, err := tmp.Write(raw); err != nil {
			_ = tmp.Close()
			return err
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			return err
		}
		if err := tmp.Close(); err != nil {
			return err
		}
		return os.Rename(tmpName, p)
	})
	if err != nil {
		return "", err
	}
	return instID, nil
}

// activePublisherEvidence binds the current publisher process's runtime
// evidence file to Runner.OnAttach / Runner.OnState so confirmed authenticated
// session identity is recorded ONLY after relay handshake confirmation and
// invalidated on disconnect (OCL-R17-003).
var activePublisherMu sync.Mutex
var activePublisherCtx struct {
	profile    string
	name       string
	instanceID string
	keyID      string
	generation uint64
}

func registerActivePublisherEvidence(profile, name, instanceID, keyID string) func() {
	regProfile := profile
	regName := name
	regInstance := instanceID
	activePublisherMu.Lock()
	activePublisherCtx.profile = regProfile
	activePublisherCtx.name = regName
	activePublisherCtx.instanceID = regInstance
	activePublisherCtx.keyID = strings.TrimSpace(keyID)
	activePublisherCtx.generation = 0
	activePublisherMu.Unlock()
	return func() {
		// OCL-R18-009 / OCL-R19-009: Bind cleanup strictly to this
		// registration's immutable (profile, name, instanceID) identity rather
		// than whichever publisher currently occupies activePublisherCtx.
		var expectedGen uint64
		activePublisherMu.Lock()
		if activePublisherCtx.instanceID == regInstance {
			expectedGen = activePublisherCtx.generation
			activePublisherCtx.profile = ""
			activePublisherCtx.name = ""
			activePublisherCtx.instanceID = ""
			activePublisherCtx.keyID = ""
			activePublisherCtx.generation = 0
		}
		activePublisherMu.Unlock()
		if regName != "" && regInstance != "" {
			_ = updateRuntimeAttachmentEvidence(regProfile, regName, regInstance, "", "", 0, expectedGen, false)
		}
	}
}

func recordActivePublisherAttachment(runnerKeyID, sessionID string, generation uint64) error {
	activePublisherMu.Lock()
	ctx := activePublisherCtx
	if ctx.name != "" && ctx.instanceID != "" {
		activePublisherCtx.generation = generation
	}
	activePublisherMu.Unlock()
	if ctx.name == "" || ctx.instanceID == "" {
		return nil
	}
	authKeyID := strings.TrimSpace(runnerKeyID)
	if authKeyID == "" {
		authKeyID = ctx.keyID
	}
	if authKeyID == "" {
		return nil
	}
	return updateRuntimeAttachmentEvidence(ctx.profile, ctx.name, ctx.instanceID, authKeyID, sessionID, generation, 0, true)
}

func clearActivePublisherAttachment() error {
	activePublisherMu.Lock()
	ctx := activePublisherCtx
	activePublisherMu.Unlock()
	if ctx.name == "" || ctx.instanceID == "" {
		return nil
	}
	return updateRuntimeAttachmentEvidence(ctx.profile, ctx.name, ctx.instanceID, "", "", 0, ctx.generation, false)
}

func updateRuntimeAttachmentEvidence(profile, name, instanceID, authKeyID, sessionID string, generation, expectedGeneration uint64, attached bool) error {
	return withServiceFlock(profile, name, "evidence", func() error {
		p, err := runtimeEvidencePath(profile, name, runtimeRolePublisher)
		if err != nil {
			return err
		}
		ev, ok := readRuntimeEvidenceFileRaw(p)
		if !ok || ev.RuntimeInstance != instanceID {
			return nil
		}
		if attached {
			ev.AuthenticatedSessionKeyID = strings.TrimSpace(authKeyID)
			ev.SessionID = strings.TrimSpace(sessionID)
			ev.SessionGeneration = generation
			ev.AttachmentConfirmedAt = time.Now().UTC().Format(time.RFC3339Nano)
		} else {
			// OCL-R18-009: Invalidate only matching session generation (if set)
			// so a delayed disconnect from an older session never clears a newer one.
			if expectedGeneration > 0 && ev.SessionGeneration > expectedGeneration {
				return nil
			}
			ev.AuthenticatedSessionKeyID = ""
			ev.SessionID = ""
			ev.SessionGeneration = 0
			ev.AttachmentConfirmedAt = ""
		}
		raw, err := json.MarshalIndent(ev, "", "  ")
		if err != nil {
			return err
		}
		return secfile.WriteAtomic(p, raw, 0o600)
	})
}

// removeRuntimeConfigEvidence performs ownership-checked cleanup under the same
// per-service flock used for publication, so an older process finishing
// shutdown can never delete a newer replacement's evidence (OCL-R6-002).
func removeRuntimeConfigEvidence(profile, name, role, instanceID string) {
	if role == "" {
		role = runtimeRolePublisher
	}
	p, err := runtimeEvidencePath(profile, name, role)
	if err != nil {
		return
	}
	_ = withServiceFlock(profile, name, "evidence", func() error {
		ev, ok := readRuntimeEvidenceFileRaw(p)
		if !ok {
			return nil
		}
		if instanceID != "" && ev.RuntimeInstance != instanceID {
			return nil
		}
		if ev.PID != os.Getpid() {
			return nil
		}
		_ = os.Remove(p)
		return nil
	})
}

// removeRuntimeConfigEvidenceForServiceID removes a runtime evidence file ONLY
// when its persisted ServiceID matches expectedServiceID under the per-service
// evidence flock, guaranteeing tombstone cleanup NEVER deletes evidence owned
// by a replacement service that reused the same name (OCL-R11-004).
func removeRuntimeConfigEvidenceForServiceID(profile, name, role, expectedServiceID string) error {
	if role == "" {
		role = runtimeRolePublisher
	}
	p, err := runtimeEvidencePath(profile, name, role)
	if err != nil {
		return err
	}
	return withServiceFlock(profile, name, "evidence", func() error {
		ev, ok := readRuntimeEvidenceFileRaw(p)
		if !ok {
			if _, serr := os.Lstat(p); os.IsNotExist(serr) {
				return nil
			}
			// Do not blindly delete an unreadable file if we cannot prove ownership.
			return nil
		}
		if expectedServiceID == "" || ev.ServiceID != expectedServiceID {
			// Belongs to a replacement service or unknown owner: leave untouched!
			return nil
		}
		if rerr := os.Remove(p); rerr != nil && !os.IsNotExist(rerr) {
			return rerr
		}
		return nil
	})
}

func readRuntimeEvidenceFileRaw(p string) (RuntimeConfigEvidence, bool) {
	raw, err := secfile.ReadProtectedFile(p, 8192)
	if err != nil {
		return RuntimeConfigEvidence{}, false
	}
	var ev RuntimeConfigEvidence
	if err := json.Unmarshal(raw, &ev); err != nil {
		return RuntimeConfigEvidence{}, false
	}
	return ev, true
}

// RuntimeEvidenceExpectation specifies exact identity and execution checks for
// validating a live runtime evidence receipt (OCL-R11-011, OCL-R11-013).
type RuntimeEvidenceExpectation struct {
	Profile       string
	ServiceName   string
	Role          string
	ServiceID     string
	ConfigDigest  string
	MainPID       int
	InvocationID  string
	PublicationID string
	ExecPath      string
}

// readRuntimeConfigEvidence loads and strictly validates runtime configuration
// evidence against immutable service identity, exact config digest, live
// process start identity (defeating PID reuse), and systemd MainPID /
// InvocationID when available (OCL-R6-001, OCL-R11-011..013).
func readRuntimeConfigEvidence(
	profile, name, role, expectedServiceID, expectedConfigDigest string,
	expectedMainPID int,
	expectedInvocationID string,
) (RuntimeConfigEvidence, bool) {
	return verifyRuntimeConfigEvidence(RuntimeEvidenceExpectation{
		Profile:      profile,
		ServiceName:  name,
		Role:         role,
		ServiceID:    expectedServiceID,
		ConfigDigest: expectedConfigDigest,
		MainPID:      expectedMainPID,
		InvocationID: expectedInvocationID,
	})
}

func verifyRuntimeConfigEvidence(exp RuntimeEvidenceExpectation) (RuntimeConfigEvidence, bool) {
	role := exp.Role
	if role == "" {
		role = runtimeRolePublisher
	}
	if exp.ConfigDigest == "" {
		// Unreadable required env-file or empty digest must fail closed (OCL-R11-012).
		return RuntimeConfigEvidence{}, false
	}
	p, err := runtimeEvidencePath(exp.Profile, exp.ServiceName, role)
	if err != nil {
		return RuntimeConfigEvidence{}, false
	}
	ev, ok := readRuntimeEvidenceFileRaw(p)
	if !ok {
		return RuntimeConfigEvidence{}, false
	}
	if ev.ServiceName != exp.ServiceName || ev.Role != role || ev.ConfigGeneration <= 0 || ev.PID <= 0 || ev.RuntimeInstance == "" {
		return RuntimeConfigEvidence{}, false
	}
	// OCL-R9-006: Fail closed on empty or mismatched profile.
	if exp.Profile != "" && ev.Profile != exp.Profile {
		return RuntimeConfigEvidence{}, false
	}
	// Fail closed: when an immutable service identity is expected, empty or
	// mismatched ev.ServiceID is rejected.
	if exp.ServiceID != "" && ev.ServiceID != exp.ServiceID {
		return RuntimeConfigEvidence{}, false
	}
	if ev.ConfigDigest != exp.ConfigDigest {
		return RuntimeConfigEvidence{}, false
	}
	// OCL-R11-013: Bind publication and executable evidence when expected.
	if exp.PublicationID != "" && ev.PublicationID != "" && ev.PublicationID != exp.PublicationID {
		return RuntimeConfigEvidence{}, false
	}
	if exp.ExecPath != "" && ev.ExecPath != "" && ev.ExecPath != exp.ExecPath {
		return RuntimeConfigEvidence{}, false
	}
	obsTime, perr := time.Parse(time.RFC3339Nano, ev.ObservedAt)
	if perr != nil || obsTime.IsZero() || obsTime.After(time.Now().UTC().Add(5*time.Minute)) {
		return RuntimeConfigEvidence{}, false
	}
	if exp.MainPID > 0 && ev.PID != exp.MainPID {
		return RuntimeConfigEvidence{}, false
	}
	if exp.InvocationID != "" && ev.InvocationID != exp.InvocationID {
		return RuntimeConfigEvidence{}, false
	}
	// Defeat PID reuse: require live /proc/<pid>/stat starttime to match.
	liveStartID, serr := readProcessStartID(ev.PID)
	if serr != nil || ev.ProcessStartID == "" || liveStartID != ev.ProcessStartID {
		return RuntimeConfigEvidence{}, false
	}
	// OCL-R11-011: For schema v2 managed-backend evidence, child identity and
	// liveness are MANDATORY (never optional).
	if role == runtimeRoleBackend && ev.SchemaVersion >= currentEvidenceSchemaVersion {
		if ev.ChildPID <= 0 || ev.ChildStartID == "" || ev.ExecPath == "" {
			return RuntimeConfigEvidence{}, false
		}
	}
	if ev.ChildPID > 0 {
		childStart, cerr := readProcessStartID(ev.ChildPID)
		if cerr != nil || ev.ChildStartID == "" || childStart != ev.ChildStartID {
			return RuntimeConfigEvidence{}, false
		}
	}
	return ev, true
}

// formatRuntimeGenMismatch describes why a serving runtime has not yet settled
// targetGen.
func formatRuntimeGenMismatch(observed, target int64) string {
	if observed <= 0 {
		return fmt.Sprintf("runtime configuration generation unverified (awaiting live publisher evidence for generation %d)", target)
	}
	return fmt.Sprintf("runtime configuration generation mismatch (observed=%d, target=%d)", observed, target)
}
