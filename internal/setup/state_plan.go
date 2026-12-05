package setup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// Canonical setup state-machine stages shared between the setup domain and CLI
// adapter (ARCH-006).
const (
	StageDetected          = "DETECTED"
	StageDNSUpdated        = "DNS_UPDATED"
	StageDNSVerified       = "DNS_VERIFIED"
	StageArtifactsRendered = "ARTIFACTS_RENDERED"
	StageSystemInstalled   = "SYSTEM_INSTALLED"
	StageRelayReady        = "RELAY_READY"
	StageEdgeReady         = "EDGE_READY"
	StageRefreshTimerReady = "REFRESH_TIMER_READY"
	StageComplete          = "COMPLETE"

	StateSchemaVersion = 2
	TemplateVersion    = 3 // incremented for Unix-edge socket + ocliv-edge group contract (OCL-R16-015)
)

// StageOrder defines the canonical progression of setup checkpoints.
var StageOrder = []string{
	StageDetected,
	StageDNSUpdated,
	StageDNSVerified,
	StageArtifactsRendered,
	StageSystemInstalled,
	StageRelayReady,
	StageEdgeReady,
	StageRefreshTimerReady,
	StageComplete,
}

// StageIndex returns the zero-based index of stage in StageOrder, or -1.
func StageIndex(stage string) int {
	s := strings.ToUpper(strings.TrimSpace(stage))
	for i, candidate := range StageOrder {
		if candidate == s {
			return i
		}
	}
	return -1
}

// StageAtOrBefore reports whether stage a is at or before stage b in StageOrder.
func StageAtOrBefore(a, b string) bool {
	ia, ib := StageIndex(a), StageIndex(b)
	return ia >= 0 && ib >= 0 && ia <= ib
}

// State persists versioned non-secret setup progress so an interrupted setup
// can revalidate external evidence and resume cleanly without persisting raw
// credentials (ARCH-006).
type State struct {
	SchemaVersion            int               `json:"schema_version"`
	TemplateVersion          int               `json:"template_version,omitempty"`
	Fingerprint              string            `json:"fingerprint,omitempty"`
	DetectedPath             string            `json:"detected_path,omitempty"`
	Hostname                 string            `json:"hostname,omitempty"`
	RelayHost                string            `json:"relay_host,omitempty"`
	EdgeMode                 string            `json:"edge_mode,omitempty"`
	EdgeSocket               string            `json:"edge_socket,omitempty"`
	ACMEEmail                string            `json:"acme_email,omitempty"`
	DNSProvider              string            `json:"dns_provider,omitempty"`
	DNSEnvName               string            `json:"dns_env_name,omitempty"`
	DNS01TokenFile           string            `json:"dns01_token_file,omitempty"` // path reference only; never contains secret value
	OutDir                   string            `json:"out_dir,omitempty"`
	DataDir                  string            `json:"data_dir,omitempty"`
	ArtifactDigests          map[string]string `json:"artifact_digests,omitempty"`           // non-secret SHA-256 digests of rendered Caddyfile/relay.env/unit (OCL-R18-010, OCL-R19-010)
	InstalledArtifactDigests map[string]string `json:"installed_artifact_digests,omitempty"` // non-secret SHA-256 digests of installed Caddyfile/relay.env/unit (OCL-R19-011)
	CompletedStage           string            `json:"completed_stage,omitempty"`
	StageEvidence            map[string]string `json:"stage_evidence,omitempty"`
	Blocker                  string            `json:"blocker,omitempty"`
	BinaryVersion            string            `json:"binary_version,omitempty"`
	UpdatedAt                string            `json:"updated_at,omitempty"`
}

// Fingerprint captures every non-secret deployment-affecting input so any
// change to topology, DNS provider/env-var name, paths, Caddy version, or
// rendered template version invalidates stale resume evidence (ARCH-006).
type Fingerprint struct {
	Hostname          string `json:"hostname"`
	EdgeMode          string `json:"edge_mode"`
	EdgeSocket        string `json:"edge_socket,omitempty"`
	ACMEEmail         string `json:"acme_email"`
	DNSProvider       string `json:"dns_provider"`
	DNSEnvName        string `json:"dns_env_name"`
	DNS01TokenFileRef string `json:"dns01_token_file_ref,omitempty"` // non-secret path reference only
	OutDir            string `json:"out_dir"`
	DataDir           string `json:"data_dir"`
	CaddyVersion      string `json:"caddy_version"`
	TemplateVersion   int    `json:"template_version"`
}

// ComputeFingerprint returns the canonical SHA-256 hex fingerprint for fp.
func ComputeFingerprint(fp Fingerprint) string {
	fp.Hostname = strings.ToLower(strings.TrimSpace(fp.Hostname))
	fp.EdgeMode = strings.TrimSpace(fp.EdgeMode)
	fp.EdgeSocket = strings.TrimSpace(fp.EdgeSocket)
	fp.ACMEEmail = strings.TrimSpace(fp.ACMEEmail)
	fp.DNSProvider = strings.ToLower(strings.TrimSpace(fp.DNSProvider))
	fp.DNSEnvName = strings.TrimSpace(fp.DNSEnvName)
	fp.DNS01TokenFileRef = strings.TrimSpace(fp.DNS01TokenFileRef)
	fp.OutDir = strings.TrimSpace(fp.OutDir)
	fp.DataDir = strings.TrimSpace(fp.DataDir)
	if fp.CaddyVersion == "" {
		fp.CaddyVersion = PinnedCaddyVersion
	}
	if fp.TemplateVersion == 0 {
		fp.TemplateVersion = TemplateVersion
	}
	raw, _ := json.Marshal(fp)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// PlanResume determines the highest revalidated setup stage that can be safely
// skipped when resuming an interrupted setup run (ARCH-006).
func PlanResume(st State, wantFingerprint string, revalidate func(stage string) bool) (resumeStage string, revalidated []string) {
	if st.SchemaVersion != StateSchemaVersion || st.Fingerprint == "" || st.Fingerprint != wantFingerprint {
		return "", nil
	}
	limit := StageIndex(st.CompletedStage)
	if limit < 0 {
		return "", nil
	}
	for i := 0; i <= limit; i++ {
		stage := StageOrder[i]
		if revalidate != nil && !revalidate(stage) {
			break
		}
		resumeStage = stage
		revalidated = append(revalidated, stage)
	}
	return resumeStage, revalidated
}
