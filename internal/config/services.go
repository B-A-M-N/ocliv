package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/secfile"
)

var validServiceNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,47}$`)

// Service desired states stored durably in services.json.
const (
	DesiredConfigured = "configured"
	DesiredStarting   = "starting"
	DesiredEnabled    = "enabled"
	DesiredDisabled   = "disabled"
)

// CurrentIdentitySchemaVersion is incremented whenever HostedServiceIdentity
// semantics or migration invariants change.
const CurrentIdentitySchemaVersion = 1

// NewServiceID mints a 128-bit durable opaque identifier for a hosted service
// using cryptographic randomness. It fails explicitly if the random source fails.
func NewServiceID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("failed to generate cryptographic service ID: %w", err)
	}
	return "svc-" + hex.EncodeToString(raw[:]), nil
}

// HostedServiceIdentity binds a hosted service's permanent public identity
// independently of mutable local target configuration (port/host/exec).
type HostedServiceIdentity struct {
	SchemaVersion int    `json:"schema_version,omitempty"`
	ServiceID     string `json:"service_id"`
	Name          string `json:"name"`
	WireLabel     string `json:"wire_label,omitempty"`
	OwnerKeyID    string `json:"owner_key_id,omitempty"`
	RelayID       string `json:"relay_id,omitempty"`
	PublicationID string `json:"publication_id,omitempty"`
}

// Backend ownership modes.
const (
	BackendAttached = "attached" // external process listens on LocalURL
	BackendManaged  = "managed"  // Ocliv supervises BackendExec -> LocalURL
)

// VerificationEvidence records the exact proven readiness stage for a
// publication, bound to its identity, URL, generation, and expiration.
type VerificationEvidence struct {
	Stage           string `json:"stage"`
	RouteID         string `json:"route_id,omitempty"`
	PublicURL       string `json:"public_url,omitempty"`
	Issuer          string `json:"issuer,omitempty"`
	ProtocolVersion string `json:"protocol_version,omitempty"`
	StateGeneration int64  `json:"state_generation,omitempty"`
	VerifiedAt      string `json:"verified_at,omitempty"`
	ExpiresAt       string `json:"expires_at,omitempty"`
	FailureReason   string `json:"failure_reason,omitempty"`
}

// RebindPhase represents the explicit durable lifecycle phase of a service
// configuration rebind or startup operation (OCL-R6-004). Transition decisions
// MUST read Phase rather than diagnostic LastErrorCode strings.
type RebindPhase string

const (
	RebindPhasePending        RebindPhase = "PENDING"
	RebindPhaseApplying       RebindPhase = "APPLYING"
	RebindPhaseAwaitingProof  RebindPhase = "AWAITING_PROOF"
	RebindPhaseVerified       RebindPhase = "VERIFIED"
	RebindPhaseRecoveryNeeded RebindPhase = "RECOVERY_NEEDED"
)

// RecoveryDisposition separates evidence-recovery inspection from authorized
// re-execution so expired proof deadlines or uncertain APPLYING outcomes never
// automatically trigger blind restart loops (OCL-R10-001, OCL-R10-003).
type RecoveryDisposition string

const (
	RecoveryInspectOnly RecoveryDisposition = "INSPECT_ONLY"
	RecoveryResume      RecoveryDisposition = "RESUME_EXECUTION"
	RecoveryReexecute   RecoveryDisposition = "REEXECUTE_AUTHORIZED"
	RecoveryManual      RecoveryDisposition = "MANUAL_INTERVENTION"
)

// ExecutionStepState records independent progress of managed backend and
// publisher execution steps within one lifecycle operation (OCL-R10-004).
type ExecutionStepState string

const (
	StepNotRequired ExecutionStepState = "NOT_REQUIRED"
	StepPending     ExecutionStepState = "PENDING"
	StepSubmitted   ExecutionStepState = "SUBMITTED"
	StepVerified    ExecutionStepState = "VERIFIED"
	StepUncertain   ExecutionStepState = "UNCERTAIN"
)

// ReconcileStatus tracks durable operation ownership, step progress, bounded
// backoff, and terminal revocation/auth fences for a managed service.
type ReconcileStatus struct {
	OperationID                   string              `json:"operation_id,omitempty"`
	OperationKind                 string              `json:"operation_kind,omitempty"`
	SupersededOperationID         string              `json:"superseded_operation_id,omitempty"`
	SupersededReason              string              `json:"superseded_reason,omitempty"`
	Phase                         RebindPhase         `json:"phase,omitempty"`
	Disposition                   RecoveryDisposition `json:"disposition,omitempty"`
	BackendStep                   ExecutionStepState  `json:"backend_step,omitempty"`
	PublisherStep                 ExecutionStepState  `json:"publisher_step,omitempty"`
	ObservedGeneration            int64               `json:"observed_generation,omitempty"`
	LastGoodGeneration            int64               `json:"last_good_generation,omitempty"`
	PendingRebindGeneration       int64               `json:"pending_rebind_generation,omitempty"`
	PreviousPublisherPID          int                 `json:"previous_publisher_pid,omitempty"`
	PreviousPublisherInvocationID string              `json:"previous_publisher_invocation_id,omitempty"`
	PreviousPublisherJob          string              `json:"previous_publisher_job,omitempty"`
	PreviousBackendPID            int                 `json:"previous_backend_pid,omitempty"`
	PreviousBackendInvocationID   string              `json:"previous_backend_invocation_id,omitempty"`
	PreviousBackendJob            string              `json:"previous_backend_job,omitempty"`
	IntendedKeyID                 string              `json:"intended_key_id,omitempty"`
	RequiresBackendRestart        bool                `json:"requires_backend_restart,omitempty"`
	ExecutionStartedAt            string              `json:"execution_started_at,omitempty"`
	ProofDeadline                 string              `json:"proof_deadline,omitempty"`
	Attempt                       uint32              `json:"attempt,omitempty"`
	NextRetryAt                   string              `json:"next_retry_at,omitempty"`
	LastTransitionAt              string              `json:"last_transition_at,omitempty"`
	FailureLayer                  string              `json:"failure_layer,omitempty"`        // backend | agent | lease | publication | authorization | edge | client
	ErrorClassification           string              `json:"error_classification,omitempty"` // retryable | terminal
	LastErrorCode                 string              `json:"last_error_code,omitempty"`
	LastErrorDetail               string              `json:"last_error_detail,omitempty"`
	LastConfirmedStage            string              `json:"last_confirmed_stage,omitempty"`
	LastVerifiedPublicURL         string              `json:"last_verified_public_url,omitempty"`
	Terminal                      bool                `json:"terminal,omitempty"`
}

// GoogleCutoverRecord tracks crash-recoverable two-identity client replacement.
type GoogleCutoverRecord struct {
	OperationID     string `json:"operation_id"`
	OldClientID     string `json:"old_client_id"`
	NewClientID     string `json:"new_client_id"`
	OldTenant       string `json:"old_tenant"`
	NewTenant       string `json:"new_tenant"`
	RouteID         string `json:"route_id"`
	CandidateStatus string `json:"candidate_status"`
	RecoveryState   string `json:"recovery_state"`
}

// ProviderBinding records an operator-approved external client binding
// (e.g. Google Connected App / Gemini / ChatGPT) beside the service URL.
type ProviderBinding struct {
	Provider          string               `json:"provider"`
	ConnectionType    string               `json:"connection_type,omitempty"`
	ClientID          string               `json:"client_id,omitempty"`
	CandidateClientID string               `json:"candidate_client_id,omitempty"`
	Cutover           *GoogleCutoverRecord `json:"cutover,omitempty"`
	RevokedClientIDs  []string             `json:"revoked_client_ids,omitempty"`
	RedirectURIs      []string             `json:"redirect_uris,omitempty"`
	AuthMode          string               `json:"auth_mode,omitempty"`
	Fingerprint       string               `json:"fingerprint,omitempty"`
	Status            string               `json:"status,omitempty"` // "pending" | "active" | "revoked" | "REVOCATION_UNCONFIRMED" | "CUTOVER_INCOMPLETE"
	Stage             string               `json:"stage,omitempty"`  // CONFIGURED | DOMAIN_READY | CLIENT_APPROVED | AUTH_TESTED | MCP_TESTED | PROVIDER_LINKED | REVOKED
	StageTimestamps   map[string]string    `json:"stage_timestamps,omitempty"`
	LastVerifiedAt    string               `json:"last_verified_at,omitempty"`
	NextAction        string               `json:"next_action,omitempty"`
	UpdatedAt         string               `json:"updated_at,omitempty"`
}

// ServiceRecord is the durable operator-configured service definition.
// Publication identity is bound to Name (never derived from a local TCP port)
// and Profile/RelayURL (never silently switched by active-profile changes).
type ServiceRecord struct {
	Name                    string                     `json:"name"`
	Type                    string                     `json:"type"`                   // "mcp" | "http"
	BackendMode             string                     `json:"backend_mode,omitempty"` // "attached" | "managed"
	BackendExec             string                     `json:"backend_exec,omitempty"`
	BackendArgs             []string                   `json:"backend_args,omitempty"`
	BackendWorkDir          string                     `json:"backend_workdir,omitempty"`
	BackendEnvFile          string                     `json:"backend_env_file,omitempty"`
	LocalURL                string                     `json:"local_url,omitempty"`
	StdioCmd                []string                   `json:"stdio_cmd,omitempty"`
	StdioDir                string                     `json:"stdio_dir,omitempty"`
	StdioEnv                []string                   `json:"stdio_env,omitempty"`
	Auth                    string                     `json:"auth"`
	RelayURL                string                     `json:"relay_url,omitempty"`
	Profile                 string                     `json:"profile,omitempty"`
	DesiredState            string                     `json:"desired_state"`
	Revision                int64                      `json:"revision"`
	StartupGeneration       int64                      `json:"startup_generation,omitempty"`
	ConfigGeneration        int64                      `json:"config_generation,omitempty"`
	AppliedConfigGeneration int64                      `json:"applied_config_generation,omitempty"`
	StateGeneration         int64                      `json:"state_generation,omitempty"`
	Identity                *HostedServiceIdentity     `json:"identity,omitempty"`
	PublicationID           string                     `json:"publication_id,omitempty"`
	LeaseID                 string                     `json:"lease_id,omitempty"`
	PublicURL               string                     `json:"public_url,omitempty"`
	PublicVerified          bool                       `json:"public_verified,omitempty"`
	VerificationEvidence    *VerificationEvidence      `json:"verification_evidence,omitempty"`
	Reconcile               *ReconcileStatus           `json:"reconcile,omitempty"`
	ProviderBindings        map[string]ProviderBinding `json:"provider_bindings,omitempty"`
	SystemdUnit             string                     `json:"systemd_unit,omitempty"`
	BackendUnit             string                     `json:"backend_unit,omitempty"`
	LastVerifiedAt          string                     `json:"last_verified_at,omitempty"`
	LastFailure             string                     `json:"last_failure,omitempty"`
	LastRecoveryAction      string                     `json:"last_recovery_action,omitempty"`
	CreatedAt               string                     `json:"created_at"`
	UpdatedAt               string                     `json:"updated_at"`
}

// ValidateServiceName enforces a safe, explicit service identifier.
func ValidateServiceName(name string) error {
	if !validServiceNameRe.MatchString(name) {
		return fmt.Errorf("invalid service name %q: must match ^[A-Za-z][A-Za-z0-9_-]{0,47}$", name)
	}
	return nil
}

// ValidateServiceLocalURL enforces loopback HTTP or an absolute Unix socket path.
func ValidateServiceLocalURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid local URL %q: %w", raw, err)
	}
	switch u.Scheme {
	case "http":
		h := u.Hostname()
		if h != "127.0.0.1" && h != "::1" && h != "localhost" {
			return fmt.Errorf("local URL %q must target loopback (127.0.0.1, ::1, or localhost)", raw)
		}
		if u.Port() == "" {
			return fmt.Errorf("local URL %q must include an explicit port", raw)
		}
		if u.User != nil {
			return fmt.Errorf("local URL %q must not contain userinfo", raw)
		}
		return nil
	case "unix":
		if u.Path == "" || !filepath.IsAbs(u.Path) {
			return fmt.Errorf("unix socket URL %q must have an absolute path", raw)
		}
		return nil
	default:
		return fmt.Errorf("unsupported local URL scheme %q (want http or unix)", u.Scheme)
	}
}

// ServiceStore manages owner-only (0600) durable service records in
// services.json with interprocess file locking (flock) and monotonic revisions.
type ServiceStore struct {
	path     string
	lockPath string
}

// OpenServiceStore returns a ServiceStore backed by <dir>/services.json.
func OpenServiceStore(dir string) *ServiceStore {
	return &ServiceStore{
		path:     filepath.Join(dir, "services.json"),
		lockPath: filepath.Join(dir, "services.lock"),
	}
}

func (s *ServiceStore) withLock(fn func() error) error {
	return secfile.WithFileLock(s.lockPath, fn)
}

func (s *ServiceStore) loadMap() (map[string]ServiceRecord, error) {
	b, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return map[string]ServiceRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]ServiceRecord
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("corrupt service store %s: %w", s.path, err)
	}
	if m == nil {
		m = map[string]ServiceRecord{}
	}
	return m, nil
}

func (s *ServiceStore) saveMap(m map[string]ServiceRecord) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".services-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return err
	}
	dir, derr := os.Open(filepath.Dir(s.path))
	if derr != nil {
		return fmt.Errorf("rename succeeded, but directory durability check failed: %w", derr)
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		return fmt.Errorf("rename succeeded, but directory sync failed: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("rename succeeded, but directory close failed: %w", closeErr)
	}
	return nil
}

func (s *ServiceStore) List() ([]ServiceRecord, error) {
	var out []ServiceRecord
	err := s.withLock(func() error {
		m, err := s.loadMap()
		if err != nil {
			return err
		}
		out = make([]ServiceRecord, 0, len(m))
		for _, r := range m {
			out = append(out, r)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return nil
	})
	return out, err
}

func (s *ServiceStore) Get(name string) (ServiceRecord, bool, error) {
	var rec ServiceRecord
	var ok bool
	err := s.withLock(func() error {
		m, err := s.loadMap()
		if err != nil {
			return err
		}
		rec, ok = m[name]
		return nil
	})
	return rec, ok, err
}

// Sentinel errors for atomic service creation (A8).
var (
	ErrServiceAlreadyExists  = errors.New("service already exists")
	ErrServiceLabelCollision = errors.New("service canonical wire label collision")
)

// CreateAtomic creates rec under a single flock transaction, atomically
// checking exact-name uniqueness, canonical wire-label collision, assigning
// timestamps and initial revision, and saving durably (A8).
func (s *ServiceStore) CreateAtomic(rec ServiceRecord) (ServiceRecord, error) {
	if err := ValidateServiceName(rec.Name); err != nil {
		return ServiceRecord{}, err
	}
	var created ServiceRecord
	err := s.withLock(func() error {
		m, err := s.loadMap()
		if err != nil {
			return err
		}
		if _, exists := m[rec.Name]; exists {
			return fmt.Errorf("%w: service %q already exists (use `ocliv service update %s`)", ErrServiceAlreadyExists, rec.Name, rec.Name)
		}
		wantWire := strings.ToLower(strings.TrimSpace(rec.Name))
		if rec.Identity != nil && rec.Identity.WireLabel != "" {
			wantWire = strings.ToLower(strings.TrimSpace(rec.Identity.WireLabel))
		}
		for _, other := range m {
			otherWire := strings.ToLower(strings.TrimSpace(other.Name))
			if other.Identity != nil && other.Identity.WireLabel != "" {
				otherWire = strings.ToLower(strings.TrimSpace(other.Identity.WireLabel))
			}
			if otherWire == wantWire && other.Type == rec.Type {
				return fmt.Errorf("%w: service name %q collides on canonical wire label %q with existing service %q", ErrServiceLabelCollision, rec.Name, wantWire, other.Name)
			}
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		if rec.CreatedAt == "" {
			rec.CreatedAt = now
		}
		rec.UpdatedAt = now
		if rec.Revision <= 0 {
			rec.Revision = 1
		}
		m[rec.Name] = rec
		if err := s.saveMap(m); err != nil {
			return err
		}
		created = rec
		return nil
	})
	return created, err
}

// Put writes rec under flock, incrementing Revision monotonically.
func (s *ServiceStore) Put(rec ServiceRecord) error {
	if err := ValidateServiceName(rec.Name); err != nil {
		return err
	}
	return s.withLock(func() error {
		m, err := s.loadMap()
		if err != nil {
			return err
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		if prev, ok := m[rec.Name]; ok {
			if rec.CreatedAt == "" && prev.CreatedAt != "" {
				rec.CreatedAt = prev.CreatedAt
			}
			if prev.Revision >= rec.Revision {
				rec.Revision = prev.Revision + 1
			}
		} else {
			if rec.CreatedAt == "" {
				rec.CreatedAt = now
			}
			if rec.Revision <= 0 {
				rec.Revision = 1
			}
		}
		rec.UpdatedAt = now
		m[rec.Name] = rec
		return s.saveMap(m)
	})
}

// UpdateCAS atomically mutates an existing record if its Revision matches expectedRev.
func (s *ServiceStore) UpdateCAS(name string, expectedRev int64, fn func(*ServiceRecord) error) (ServiceRecord, error) {
	var updated ServiceRecord
	err := s.withLock(func() error {
		m, err := s.loadMap()
		if err != nil {
			return err
		}
		rec, ok := m[name]
		if !ok {
			return fmt.Errorf("unknown service %q", name)
		}
		if expectedRev > 0 && rec.Revision != expectedRev {
			return fmt.Errorf("concurrent modification on service %q (revision %d != %d)", name, rec.Revision, expectedRev)
		}
		if err := fn(&rec); err != nil {
			return err
		}
		rec.Revision++
		rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
		m[name] = rec
		updated = rec
		return s.saveMap(m)
	})
	return updated, err
}

func (s *ServiceStore) Delete(name string) (bool, error) {
	return s.DeleteCAS(name, 0, "")
}

// DeleteCAS conditionally deletes a service record only when its Revision (if
// expectedRev > 0) and immutable Identity.ServiceID (if expectedServiceID != "")
// match, preventing a stale removal from deleting a replacement service that
// reused the same name (OCL-R8-004).
func (s *ServiceStore) DeleteCAS(name string, expectedRev int64, expectedServiceID string) (bool, error) {
	var deleted bool
	err := s.withLock(func() error {
		m, err := s.loadMap()
		if err != nil {
			return err
		}
		cur, ok := m[name]
		if !ok {
			return nil
		}
		if expectedRev > 0 && cur.Revision != expectedRev {
			return fmt.Errorf("concurrent modification on service %q during delete (revision %d != %d)", name, cur.Revision, expectedRev)
		}
		if expectedServiceID != "" {
			curID := ""
			if cur.Identity != nil {
				curID = cur.Identity.ServiceID
			}
			if curID != expectedServiceID {
				return fmt.Errorf("immutable service identity mismatch on %q during delete (%q != %q)", name, curID, expectedServiceID)
			}
		}
		delete(m, name)
		deleted = true
		return s.saveMap(m)
	})
	return deleted, err
}
