package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/B-A-M-N/ocliv/internal/apperr"
	"github.com/B-A-M-N/ocliv/internal/authz"
	"github.com/B-A-M-N/ocliv/internal/identity"
)

// PrivateConnectionView combines durable enrollment state with authoritative
// relay host observations to project the real connection lifecycle
// (OCL-ENR-011, OCL-ENR-012, OCL-CLOSE-003). AuthorizationState and
// ActivityState are independent dimensions; LifecycleState is the
// backward-compatible UI summary of both.
type PrivateConnectionView struct {
	ConnectionID       string   `json:"connection_id"`
	RouteID            string   `json:"route_id"`
	Label              string   `json:"label,omitempty"`
	AllowedScopes      []string `json:"allowed_scopes"`
	EnrollmentState    string   `json:"enrollment_state"`
	AuthorizationState string   `json:"authorization_state"`
	ActivityState      string   `json:"activity_state"`
	LifecycleState     string   `json:"lifecycle_state"`
	ClientID           string   `json:"client_id,omitempty"`
	CreatedAt          string   `json:"created_at"`
	ExpiresAt          string   `json:"expires_at"`
	RedeemedAt         string   `json:"redeemed_at,omitempty"`
	RevokedAt          string   `json:"revoked_at,omitempty"`
	// LastSuccessAt is the ObservedAt of the newest successful host
	// observation attributable to this connection (OCL-R28-012): reported
	// SEPARATELY from AuthorizationState so historical activity is never
	// summarized as current authority ("Authorized / last tool use 14m
	// ago"), never a single "Operational" verdict.
	LastSuccessAt                string `json:"last_success_at,omitempty"`
	CanReauthorize               bool   `json:"can_reauthorize"`
	CanRevoke                    bool   `json:"can_revoke"`
	ReauthorizeUnavailableReason string `json:"reauthorize_unavailable_reason,omitempty"`
}

// PublicationManagementTarget is the typed, complete identity snapshot for
// one published service's owner management operations (OCL-CLOSE-004). The
// service resolver returns it once; every downstream management call uses the
// same resolved key and IDs — the CLI never reloads the publisher identity
// mid-operation or juggles untyped `any` key values.
type PublicationManagementTarget struct {
	RelayURL string
	TenantID string
	RouteID  string
	KeyID    string
	Key      *identity.KeyPair
}

// privateConnectionCreateResponse mirrors the relay enrollment creation reply.
// The enrollment URL inside it carries the one-time capability; it is
// returned exactly once from issuance and never persisted or logged
// (OCL-CLOSE-005).
type privateConnectionCreateResponse struct {
	EnrollmentID    string   `json:"enrollment_id"`
	RouteID         string   `json:"route_id"`
	TenantID        string   `json:"tenant_id"`
	Label           string   `json:"label"`
	AllowedScopes   []string `json:"allowed_scopes"`
	EnrollmentURL   string   `json:"enrollment_url"`
	PermanentMCPURL string   `json:"permanent_mcp_url"`
	ExpiresAt       string   `json:"expires_at"`
}

// CreatePrivateConnection is the typed, reusable private-connection creation
// operation shared by the CLI and the Control Center (OCL-CLOSE-001,
// OCL-CLOSE-004). It validates the request through the shared authz policy
// helpers, POSTs the body-signed management request, and returns the raw
// one-time enrollment URL. Publication readiness and connection provisioning
// readiness are separate: callers decide how a provisioning failure is
// surfaced; a published service is never torn down because its private
// connection could not be created.
func CreatePrivateConnection(target PublicationManagementTarget, req authz.EnrollMintRequest, ops serviceOps) (*privateConnectionCreateResponse, int, error) {
	if _, err := authz.NormalizeEnrollmentTTL(req.TTLSeconds); err != nil {
		return nil, http.StatusBadRequest, err
	}
	if _, err := authz.ValidateEnrollmentLabel(req.Label); err != nil {
		return nil, http.StatusBadRequest, err
	}
	scopes, err := authz.NormalizeEnrollmentScopes(req.AllowedScopes)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	reqObj := map[string]any{
		"label":          req.Label,
		"ttl_seconds":    req.TTLSeconds,
		"allowed_scopes": scopes,
	}
	reqBytes, merr := json.Marshal(reqObj)
	if merr != nil {
		return nil, 0, merr
	}
	st, body, err := ops.callMgmtBody(target.RelayURL, target.Key, target.KeyID, http.MethodPost,
		"/v1/agent/mcp-routes/"+target.RouteID+"/authz/enrollments", reqBytes)
	if err != nil {
		return nil, 0, err
	}
	if st != http.StatusCreated {
		return nil, st, fmt.Errorf("relay returned HTTP %d: %s", st, strings.TrimSpace(string(body)))
	}
	var resp privateConnectionCreateResponse
	if err := json.Unmarshal(body, &resp); err != nil || resp.EnrollmentURL == "" {
		return nil, st, fmt.Errorf("invalid enrollment response from relay")
	}
	return &resp, st, nil
}

func resolveServiceManagementTarget(serviceName, profile string, ops serviceOps) (PublicationManagementTarget, int) {
	store, err := openServicesForProfile(profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect: %v\n", err)
		return PublicationManagementTarget{}, apperr.ExitInternal
	}
	rec, ok, err := store.Get(serviceName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect: %v\n", err)
		return PublicationManagementTarget{}, apperr.ExitInternal
	}
	if !ok {
		fmt.Fprintf(os.Stderr, "connect: unknown service %q\n", serviceName)
		return PublicationManagementTarget{}, apperr.ExitCLIValidation
	}
	k, kid, kerr := loadKeyForProfile(profile)
	if kerr != nil {
		fmt.Fprintf(os.Stderr, "connect: not enrolled in profile %q: %v\n", profile, kerr)
		return PublicationManagementTarget{}, apperr.ExitAuth
	}
	rURL := strings.TrimSpace(rec.RelayURL)
	if rURL == "" {
		rURL = agentRelayURLForProfile(profile)
	}
	pubID, _, found, rerr := resolveRelayPublication(rURL, k, kid, rec, ops)
	if rerr != nil {
		fmt.Fprintf(os.Stderr, "connect: relay lookup failed: %v\n", rerr)
		return PublicationManagementTarget{}, apperr.ExitRelayTLS
	}
	if !found || pubID == "" {
		fmt.Fprintf(os.Stderr, "connect: service %q is not currently published on %s\n", serviceName, rURL)
		return PublicationManagementTarget{}, apperr.ExitCLIValidation
	}
	return PublicationManagementTarget{
		RelayURL: rURL,
		RouteID:  pubID,
		KeyID:    kid,
		Key:      k,
	}, 0
}

func cmdConnectPrivate(serviceName string, argv []string, ops serviceOps) int {
	label := ""
	ttlSeconds := 0
	scopeRaw := ""
	profile := ""
	asJSON := false
	for i := 0; i < len(argv); i++ {
		switch {
		case argv[i] == "--json":
			asJSON = true
		case argv[i] == "--label" || strings.HasPrefix(argv[i], "--label="):
			v, ok := mcpFlagValue(argv, &i, "label")
			if !ok {
				return apperr.ExitCLIValidation
			}
			label = v
		case argv[i] == "--ttl" || strings.HasPrefix(argv[i], "--ttl="):
			v, ok := mcpFlagValue(argv, &i, "ttl")
			if !ok {
				return apperr.ExitCLIValidation
			}
			n, err := strconv.Atoi(v)
			if err != nil {
				fmt.Fprintln(os.Stderr, "connect: --ttl must be a whole number of seconds")
				return apperr.ExitCLIValidation
			}
			if _, terr := authz.NormalizeEnrollmentTTL(n); terr != nil {
				fmt.Fprintf(os.Stderr, "connect: --ttl must be between %d and %d seconds\n",
					int(authz.MinEnrollmentTTL/time.Second), int(authz.MaxEnrollmentTTL/time.Second))
				return apperr.ExitCLIValidation
			}
			ttlSeconds = n
		case argv[i] == "--scope" || strings.HasPrefix(argv[i], "--scope="):
			v, ok := mcpFlagValue(argv, &i, "scope")
			if !ok {
				return apperr.ExitCLIValidation
			}
			scopeRaw = v
		case argv[i] == "--profile" || strings.HasPrefix(argv[i], "--profile="):
			v, ok := mcpFlagValue(argv, &i, "profile")
			if !ok {
				return apperr.ExitCLIValidation
			}
			profile = v
		default:
			fmt.Fprintf(os.Stderr, "connect: unknown flag %q\n", argv[i])
			return apperr.ExitCLIValidation
		}
	}
	target, ec := resolveServiceManagementTarget(serviceName, profile, ops)
	if ec != 0 {
		return ec
	}
	resp, status, cerr := CreatePrivateConnection(target, authz.EnrollMintRequest{
		Label:         label,
		TTLSeconds:    ttlSeconds,
		AllowedScopes: strings.Fields(strings.ReplaceAll(scopeRaw, ",", " ")),
	}, ops)
	if cerr != nil {
		fmt.Fprintf(os.Stderr, "connect: %v\n", cerr)
		if status == http.StatusBadRequest {
			return apperr.ExitCLIValidation
		}
		if status == 0 {
			return apperr.ExitRelayTLS
		}
		return apperr.ExitInternal
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(resp)
		return 0
	}
	fmt.Printf("Service: %s\n", serviceName)
	fmt.Printf("Connection: Private MCP (%s)\n", resp.EnrollmentID)
	fmt.Printf("Authorization: Owner-authorized enrollment\n")
	fmt.Printf("Status: Ready to connect (expires %s)\n", resp.ExpiresAt)
	fmt.Printf("Connection URL: %s\n", resp.EnrollmentURL)
	return 0
}

func fetchPrivateConnections(target PublicationManagementTarget, ops serviceOps) ([]PrivateConnectionView, int) {
	st, body, cerr := ops.mgmtCall(target.RelayURL, target.Key, target.KeyID, http.MethodGet, "/v1/agent/mcp-routes/"+target.RouteID+"/authz/enrollments")
	if cerr != nil {
		fmt.Fprintf(os.Stderr, "connect: relay request failed: %v\n", cerr)
		return nil, apperr.ExitRelayTLS
	}
	if st != http.StatusOK {
		fmt.Fprintf(os.Stderr, "connect: relay returned HTTP %d: %s\n", st, strings.TrimSpace(string(body)))
		return nil, apperr.ExitInternal
	}
	var listResp struct {
		Enrollments []authz.Enrollment `json:"enrollments"`
		// OCL-R29-009: the relay's authoritative durable authorization
		// projection per enrollment. Absent (older relay) means effective
		// authority is UNVERIFIED — never silently reported as authorized.
		AuthorizationStates map[string]string `json:"authorization_states"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		fmt.Fprintln(os.Stderr, "connect: invalid enrollments response")
		return nil, apperr.ExitInternal
	}
	var obs []authz.HostObservation
	if ost, obody, oerr := ops.mgmtCall(target.RelayURL, target.Key, target.KeyID, http.MethodGet, "/v1/agent/mcp-routes/"+target.RouteID+"/observations"); oerr == nil && ost == http.StatusOK {
		var obsResp struct {
			Observations []authz.HostObservation `json:"observations"`
		}
		_ = json.Unmarshal(obody, &obsResp)
		obs = obsResp.Observations
	}
	now := time.Now().UTC()
	out := make([]PrivateConnectionView, 0, len(listResp.Enrollments))
	for _, e := range listResp.Enrollments {
		v := buildPrivateConnectionView(e, listResp.AuthorizationStates[e.ID], obs, now)
		out = append(out, v)
	}
	return out, 0
}

// buildPrivateConnectionView uses relay authority when available and derives
// actions from the enrollment lifecycle rather than presentation strings.
func buildPrivateConnectionView(e authz.Enrollment, state string, obs []authz.HostObservation, now time.Time) PrivateConnectionView {
	fallback := authz.ProjectAuthorizationState(e, now, nil, nil, nil)
	switch state {
	case authz.AuthzStateAuthorized, authz.AuthzStateRevoked, authz.AuthzStateExpired, authz.AuthzStateAwaitingConnection, authz.AuthzStateReauthorizationRequired, authz.AuthzStateUnverified:
	default:
		state = fallback
	}
	if e.RevokedAt != nil || e.State == authz.EnrollmentStateRevoked {
		state = authz.AuthzStateRevoked
	}
	activity := authz.ProjectActivityState(e, obs, now)
	lifecycle := state
	if state == authz.AuthzStateAuthorized {
		switch activity {
		case authz.ActivityStateOperational:
			lifecycle = "Operational"
		case authz.ActivityStateInitialized:
			lifecycle = "Connected"
		case authz.ActivityStateOffline:
			lifecycle = authz.AuthzStateReauthorizationRequired
		}
	}
	eligible := e.RevokedAt == nil && (e.State == authz.EnrollmentStateOpen || e.State == authz.EnrollmentStateRedeemed)
	v := PrivateConnectionView{ConnectionID: e.ID, RouteID: e.RouteID, Label: e.Label, AllowedScopes: e.AllowedScopes, EnrollmentState: e.State,
		AuthorizationState: state, ActivityState: activity, LifecycleState: lifecycle, ClientID: e.ClaimedClientID,
		CreatedAt: e.CreatedAt.UTC().Format(time.RFC3339), ExpiresAt: e.ExpiresAt.UTC().Format(time.RFC3339), CanReauthorize: eligible, CanRevoke: eligible}
	if !eligible {
		v.ReauthorizeUnavailableReason = "Enrollment is withdrawn; create a new connection."
	}
	if e.RedeemedAt != nil {
		v.RedeemedAt = e.RedeemedAt.UTC().Format(time.RFC3339)
	}
	if e.RevokedAt != nil {
		v.RevokedAt = e.RevokedAt.UTC().Format(time.RFC3339)
	}
	for _, o := range obs {
		if e.ClaimedClientID == "" || o.ClientID != e.ClaimedClientID || o.TenantID != e.TenantID || o.RouteID != e.RouteID || o.IsSynthetic || o.ResultCategory != "ok" || o.ObservedAt.IsZero() || o.ObservedAt.After(now) {
			continue
		}
		if v.LastSuccessAt == "" || o.ObservedAt.After(parseObservedAt(v.LastSuccessAt)) {
			v.LastSuccessAt = o.ObservedAt.UTC().Format(time.RFC3339Nano)
		}
	}
	return v
}

// parseObservedAt parses an RFC3339 timestamp stored in a view; a malformed
// value sorts before any real observation so a display glitch can never
// suppress a newer success.
func parseObservedAt(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func cmdConnectPrivateList(argv []string, ops serviceOps) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv connect list SERVICE [--profile PROFILE] [--json]")
		return apperr.ExitCLIValidation
	}
	serviceName := argv[0]
	profile := ""
	asJSON := false
	for i := 1; i < len(argv); i++ {
		switch {
		case argv[i] == "--json":
			asJSON = true
		case argv[i] == "--profile" || strings.HasPrefix(argv[i], "--profile="):
			v, ok := mcpFlagValue(argv, &i, "profile")
			if !ok {
				return apperr.ExitCLIValidation
			}
			profile = v
		}
	}
	target, ec := resolveServiceManagementTarget(serviceName, profile, ops)
	if ec != 0 {
		return ec
	}
	views, ec := fetchPrivateConnections(target, ops)
	if ec != 0 {
		return ec
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(views)
		return 0
	}
	if len(views) == 0 {
		fmt.Printf("No private connections provisioned for %s.\n", serviceName)
		return 0
	}
	for _, v := range views {
		lbl := v.Label
		if lbl == "" {
			lbl = "(unlabeled)"
		}
		// OCL-R28-012: authorization and activity are independent
		// dimensions. Report both plus the last successful activity time
		// instead of a single lifecycle label derived from historical
		// success.
		row := fmt.Sprintf("%s  %-14s  %-28s  %-11s  client=%s", v.ConnectionID, v.AuthorizationState, v.ActivityState, lbl, v.ClientID)
		if v.LastSuccessAt != "" {
			if t, perr := time.Parse(time.RFC3339, v.LastSuccessAt); perr == nil {
				ago := time.Since(t).Round(time.Second)
				if ago < 0 {
					ago = 0
				}
				row += fmt.Sprintf("  last success %s ago", ago)
			}
		}
		fmt.Println(row)
	}
	return 0
}

func cmdConnectPrivateStatus(argv []string, ops serviceOps) int {
	if len(argv) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ocliv connect status SERVICE CONNECTION_ID [--profile PROFILE] [--json]")
		return apperr.ExitCLIValidation
	}
	serviceName, connID := argv[0], argv[1]
	profile := ""
	asJSON := false
	for i := 2; i < len(argv); i++ {
		switch {
		case argv[i] == "--json":
			asJSON = true
		case argv[i] == "--profile" || strings.HasPrefix(argv[i], "--profile="):
			v, ok := mcpFlagValue(argv, &i, "profile")
			if !ok {
				return apperr.ExitCLIValidation
			}
			profile = v
		}
	}
	target, ec := resolveServiceManagementTarget(serviceName, profile, ops)
	if ec != 0 {
		return ec
	}
	views, ec := fetchPrivateConnections(target, ops)
	if ec != 0 {
		return ec
	}
	for _, v := range views {
		if v.ConnectionID == connID {
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(v)
				return 0
			}
			// OCL-R28-012: authorization and last activity are separate
			// facts; neither one upgrades the other.
			fmt.Printf("Connection: %s\nService: %s\nAuthorization: %s\nActivity: %s\nClient: %s\nScopes: %s\n",
				v.ConnectionID, serviceName, v.AuthorizationState, v.ActivityState, v.ClientID, strings.Join(v.AllowedScopes, " "))
			if v.LastSuccessAt != "" {
				fmt.Printf("Last successful activity: %s\n", v.LastSuccessAt)
			}
			return 0
		}
	}
	fmt.Fprintf(os.Stderr, "connect status: unknown connection %q for service %q\n", connID, serviceName)
	return apperr.ExitCLIValidation
}

func cmdConnectPrivateRevoke(argv []string, ops serviceOps) int {
	if len(argv) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ocliv connect revoke SERVICE CONNECTION_ID [--profile PROFILE] [--json]")
		return apperr.ExitCLIValidation
	}
	serviceName, connID := argv[0], argv[1]
	profile := ""
	asJSON := false
	for i := 2; i < len(argv); i++ {
		switch {
		case argv[i] == "--json":
			asJSON = true
		case argv[i] == "--profile" || strings.HasPrefix(argv[i], "--profile="):
			v, ok := mcpFlagValue(argv, &i, "profile")
			if !ok {
				return apperr.ExitCLIValidation
			}
			profile = v
		}
	}
	target, ec := resolveServiceManagementTarget(serviceName, profile, ops)
	if ec != 0 {
		return ec
	}
	st, body, cerr := ops.mgmtCall(target.RelayURL, target.Key, target.KeyID, http.MethodDelete, "/v1/agent/mcp-routes/"+target.RouteID+"/authz/enrollments/"+connID)
	if cerr != nil {
		fmt.Fprintf(os.Stderr, "connect revoke: relay request failed: %v\n", cerr)
		return apperr.ExitRelayTLS
	}
	if st != http.StatusOK {
		fmt.Fprintf(os.Stderr, "connect revoke: relay returned HTTP %d: %s\n", st, strings.TrimSpace(string(body)))
		return apperr.ExitInternal
	}
	if asJSON {
		fmt.Println(strings.TrimSpace(string(body)))
		return 0
	}
	fmt.Printf("Revoked connection %s for service %s.\n", connID, serviceName)
	return 0
}

func cmdConnectPrivateReauthorize(argv []string, ops serviceOps) int {
	if len(argv) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ocliv connect reauthorize SERVICE CONNECTION_ID [--ttl SECONDS] [--profile PROFILE] [--json]")
		return apperr.ExitCLIValidation
	}
	serviceName, connID := argv[0], argv[1]
	ttlSeconds := 0
	profile := ""
	asJSON := false
	for i := 2; i < len(argv); i++ {
		switch {
		case argv[i] == "--json":
			asJSON = true
		case argv[i] == "--ttl" || strings.HasPrefix(argv[i], "--ttl="):
			v, ok := mcpFlagValue(argv, &i, "ttl")
			if !ok {
				return apperr.ExitCLIValidation
			}
			n, err := strconv.Atoi(v)
			if err != nil {
				fmt.Fprintln(os.Stderr, "connect reauthorize: --ttl must be a whole number of seconds")
				return apperr.ExitCLIValidation
			}
			if _, terr := authz.NormalizeEnrollmentTTL(n); terr != nil {
				fmt.Fprintf(os.Stderr, "connect reauthorize: --ttl must be between %d and %d seconds\n",
					int(authz.MinEnrollmentTTL/time.Second), int(authz.MaxEnrollmentTTL/time.Second))
				return apperr.ExitCLIValidation
			}
			ttlSeconds = n
		case argv[i] == "--profile" || strings.HasPrefix(argv[i], "--profile="):
			v, ok := mcpFlagValue(argv, &i, "profile")
			if !ok {
				return apperr.ExitCLIValidation
			}
			profile = v
		}
	}
	target, ec := resolveServiceManagementTarget(serviceName, profile, ops)
	if ec != 0 {
		return ec
	}
	if _, terr := authz.NormalizeEnrollmentTTL(ttlSeconds); terr != nil {
		fmt.Fprintf(os.Stderr, "connect reauthorize: --ttl must be between %d and %d seconds\n",
			int(authz.MinEnrollmentTTL/time.Second), int(authz.MaxEnrollmentTTL/time.Second))
		return apperr.ExitCLIValidation
	}
	reqBytes, _ := json.Marshal(map[string]any{"ttl_seconds": ttlSeconds})
	st, body, cerr := ops.callMgmtBody(target.RelayURL, target.Key, target.KeyID, http.MethodPost, "/v1/agent/mcp-routes/"+target.RouteID+"/authz/enrollments/"+connID+"/reauthorize", reqBytes)
	if cerr != nil {
		fmt.Fprintf(os.Stderr, "connect reauthorize: relay request failed: %v\n", cerr)
		return apperr.ExitRelayTLS
	}
	if st != http.StatusCreated {
		fmt.Fprintf(os.Stderr, "connect reauthorize: relay returned HTTP %d: %s\n", st, strings.TrimSpace(string(body)))
		return apperr.ExitInternal
	}
	var resp struct {
		EnrollmentID         string `json:"enrollment_id"`
		ReplacedEnrollmentID string `json:"replaced_enrollment_id"`
		EnrollmentURL        string `json:"enrollment_url"`
		ExpiresAt            string `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.EnrollmentURL == "" {
		fmt.Fprintln(os.Stderr, "connect reauthorize: invalid response from relay")
		return apperr.ExitInternal
	}
	if asJSON {
		fmt.Println(strings.TrimSpace(string(body)))
		return 0
	}
	fmt.Printf("Replaced connection %s with %s for %s\n", resp.ReplacedEnrollmentID, resp.EnrollmentID, serviceName)
	fmt.Printf("Status: Ready to connect (expires %s)\n", resp.ExpiresAt)
	fmt.Printf("Connection URL: %s\n", resp.EnrollmentURL)
	return 0
}
