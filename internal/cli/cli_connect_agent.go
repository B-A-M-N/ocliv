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
)

// Agent credential management CLI (OCL-AGENT-008). These commands are a
// distinct authentication mechanism from the OAuth private-connection
// workflow, exposed through the same connect surface:
//
//	ocliv connect agent create SERVICE --label LABEL [--ttl SECONDS] [--days N]
//	ocliv connect agent list SERVICE
//	ocliv connect agent status SERVICE CREDENTIAL_ID
//	ocliv connect agent rotate SERVICE CREDENTIAL_ID
//	ocliv connect agent revoke SERVICE CREDENTIAL_ID

func cmdConnectAgent(argv []string, ops serviceOps) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv connect agent <create|list|status|rotate|revoke> SERVICE [ID] [flags]")
		return apperr.ExitCLIValidation
	}
	switch argv[0] {
	case "create", "generate":
		if len(argv) < 2 {
			fmt.Fprintln(os.Stderr, "usage: ocliv connect agent create SERVICE [--label LABEL] [--ttl SECONDS] [--days N] [--profile PROFILE] [--json]")
			return apperr.ExitCLIValidation
		}
		return cmdConnectAgentCreate(argv[1], argv[2:], ops)
	case "list":
		if len(argv) < 2 {
			fmt.Fprintln(os.Stderr, "usage: ocliv connect agent list SERVICE [--profile PROFILE] [--json]")
			return apperr.ExitCLIValidation
		}
		return cmdConnectAgentList(argv[1], argv[2:], ops)
	case "status":
		if len(argv) < 3 {
			fmt.Fprintln(os.Stderr, "usage: ocliv connect agent status SERVICE CREDENTIAL_ID [--profile PROFILE] [--json]")
			return apperr.ExitCLIValidation
		}
		return cmdConnectAgentStatus(argv[1], argv[2], argv[3:], ops)
	case "rotate":
		if len(argv) < 3 {
			fmt.Fprintln(os.Stderr, "usage: ocliv connect agent rotate SERVICE CREDENTIAL_ID [--ttl SECONDS] [--profile PROFILE] [--json]")
			return apperr.ExitCLIValidation
		}
		return cmdConnectAgentRotate(argv[1], argv[2], argv[3:], ops)
	case "revoke":
		if len(argv) < 3 {
			fmt.Fprintln(os.Stderr, "usage: ocliv connect agent revoke SERVICE CREDENTIAL_ID [--profile PROFILE] [--json]")
			return apperr.ExitCLIValidation
		}
		return cmdConnectAgentRevoke(argv[1], argv[2], argv[3:], ops)
	default:
		fmt.Fprintf(os.Stderr, "unknown connect agent command %q\n", argv[0])
		return apperr.ExitCLIValidation
	}
}

type agentLifetimeOptions struct{ TTLSeconds, ExpiresInDays *int64 }

func (o agentLifetimeOptions) validate() error {
	if o.TTLSeconds != nil && o.ExpiresInDays != nil {
		return fmt.Errorf("--ttl and --days are conflicting options; use one")
	}
	if o.TTLSeconds != nil {
		_, err := authz.ValidateAgentCredentialTTLSeconds(o.TTLSeconds)
		return err
	}
	if o.ExpiresInDays != nil {
		_, err := authz.ValidateAgentCredentialExpiresInDays(o.ExpiresInDays)
		return err
	}
	return nil
}

func parseAgentLifetimeFlag(argv []string, i *int, name string) (*int64, bool) {
	v, ok := mcpFlagValue(argv, i, name)
	if !ok {
		return nil, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect agent: --%s must be a whole number\n", name)
		return nil, false
	}
	return &n, true
}

func cmdConnectAgentCreate(serviceName string, argv []string, ops serviceOps) int {
	label := ""
	var lifetime agentLifetimeOptions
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
			v, ok := parseAgentLifetimeFlag(argv, &i, "ttl")
			if !ok {
				return apperr.ExitCLIValidation
			}
			lifetime.TTLSeconds = v
		case argv[i] == "--days" || strings.HasPrefix(argv[i], "--days="):
			v, ok := parseAgentLifetimeFlag(argv, &i, "days")
			if !ok {
				return apperr.ExitCLIValidation
			}
			lifetime.ExpiresInDays = v
		case argv[i] == "--profile" || strings.HasPrefix(argv[i], "--profile="):
			v, ok := mcpFlagValue(argv, &i, "profile")
			if !ok {
				return apperr.ExitCLIValidation
			}
			profile = v
		default:
			fmt.Fprintf(os.Stderr, "connect agent: unknown flag %q\n", argv[i])
			return apperr.ExitCLIValidation
		}
	}
	if err := lifetime.validate(); err != nil {
		fmt.Fprintf(os.Stderr, "connect agent: %v\n", err)
		return apperr.ExitCLIValidation
	}
	target, ec := resolveServiceManagementTarget(serviceName, profile, ops)
	if ec != 0 {
		return ec
	}
	// Only a genuinely supplied TTL is serialized (omitempty pointer): the
	// default is expressed by OMITTING the field, never by ttl_seconds: 0.
	reqBytes, _ := json.Marshal(authz.AgentCredentialCreateRequest{Label: label, TTLSeconds: lifetime.TTLSeconds, ExpiresInDays: lifetime.ExpiresInDays})
	st, body, err := ops.callMgmtBody(target.RelayURL, target.Key, target.KeyID, http.MethodPost,
		"/v1/agent/mcp-routes/"+target.RouteID+"/authz/agent-credentials", reqBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect agent: relay request failed: %v\n", err)
		return apperr.ExitRelayTLS
	}
	if st != http.StatusCreated {
		fmt.Fprintf(os.Stderr, "connect agent: relay returned HTTP %d: %s\n", st, strings.TrimSpace(string(body)))
		if st == http.StatusBadRequest {
			return apperr.ExitCLIValidation
		}
		return apperr.ExitInternal
	}
	var resp struct {
		Credential      authz.AgentCredential `json:"credential"`
		APIKey          string                `json:"api_key"`
		MCPURL          string                `json:"mcp_url"`
		ClientID        string                `json:"client_id"`
		MCPClientConfig map[string]any        `json:"mcp_client_config"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.APIKey == "" {
		fmt.Fprintln(os.Stderr, "connect agent: invalid credential response from relay")
		return apperr.ExitInternal
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(resp)
		return 0
	}
	fmt.Printf("Agent connection created\n\n")
	fmt.Printf("Agent:      %s\n", label)
	fmt.Printf("Service:    %s\n", serviceName)
	fmt.Printf("Scope:      mcp:tools\n")
	fmt.Printf("Expires:    %s\n", resp.Credential.ExpiresAt.UTC().Format("2006-01-02"))
	fmt.Printf("Endpoint:\n%s\n\n", resp.MCPURL)
	fmt.Printf("API key:\n%s\n\n", resp.APIKey)
	fmt.Printf("Save this key securely. It will not be displayed again.\n")
	fmt.Printf("Agent environment:\n")
	fmt.Printf("  OCLIV_MCP_URL=%s\n", resp.MCPURL)
	fmt.Printf("  OCLIV_API_KEY=%s\n", resp.APIKey)
	return 0
}

// AgentCredentialView retains live relay authority alongside durable fields.
type AgentCredentialView struct {
	authz.AgentCredential
	EffectiveStatus string `json:"effective_status"`
}

func agentCredentialStatus(c authz.AgentCredential, effective string, now time.Time) string {
	switch effective {
	case "active", "expired", "revoked", "identity_revoked", "policy_denied":
		return effective
	}
	if c.RevokedAt != nil {
		return "revoked"
	}
	if c.Expired(now) {
		return "expired"
	}
	return "unknown"
}

func agentCredentialStatusLabel(s string) string {
	switch s {
	case "active":
		return "Active"
	case "expired":
		return "Expired"
	case "revoked":
		return "Revoked"
	case "identity_revoked":
		return "Identity revoked"
	case "policy_denied":
		return "Policy denied"
	default:
		return "Unverified"
	}
}

func cmdConnectAgentList(serviceName string, argv []string, ops serviceOps) int {
	profile := ""
	asJSON := false
	for i := 0; i < len(argv); i++ {
		switch {
		case argv[i] == "--json":
			asJSON = true
		case argv[i] == "--profile" || strings.HasPrefix(argv[i], "--profile="):
			v, ok := mcpFlagValue(argv, &i, "profile")
			if !ok {
				return apperr.ExitCLIValidation
			}
			profile = v
		default:
			fmt.Fprintf(os.Stderr, "connect agent: unknown flag %q\n", argv[i])
			return apperr.ExitCLIValidation
		}
	}
	target, ec := resolveServiceManagementTarget(serviceName, profile, ops)
	if ec != 0 {
		return ec
	}
	creds, ec := fetchAgentCredentials(target, ops)
	if ec != 0 {
		return ec
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(creds)
		return 0
	}
	if len(creds) == 0 {
		fmt.Printf("No agent credentials issued for %s.\n", serviceName)
		return 0
	}
	for _, c := range creds {
		state := agentCredentialStatusLabel(c.EffectiveStatus)
		lbl := c.Label
		if lbl == "" {
			lbl = "(unlabeled)"
		}
		fmt.Printf("%s  %-14s  %-20s  expires=%s\n", c.ID, state, lbl, c.ExpiresAt.UTC().Format("2006-01-02"))
	}
	return 0
}

func fetchAgentCredentials(target PublicationManagementTarget, ops serviceOps) ([]AgentCredentialView, int) {
	st, body, cerr := ops.mgmtCall(target.RelayURL, target.Key, target.KeyID, http.MethodGet,
		"/v1/agent/mcp-routes/"+target.RouteID+"/authz/agent-credentials")
	if cerr != nil {
		fmt.Fprintf(os.Stderr, "connect agent: relay request failed: %v\n", cerr)
		return nil, apperr.ExitRelayTLS
	}
	if st != http.StatusOK {
		fmt.Fprintf(os.Stderr, "connect agent: relay returned HTTP %d: %s\n", st, strings.TrimSpace(string(body)))
		return nil, apperr.ExitInternal
	}
	var listResp struct {
		AgentCredentials []authz.AgentCredential `json:"agent_credentials"`
		EffectiveStatus  map[string]string       `json:"effective_status"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		fmt.Fprintln(os.Stderr, "connect agent: invalid credentials response")
		return nil, apperr.ExitInternal
	}
	views := make([]AgentCredentialView, 0, len(listResp.AgentCredentials))
	now := time.Now().UTC()
	for _, c := range listResp.AgentCredentials {
		views = append(views, AgentCredentialView{AgentCredential: c, EffectiveStatus: agentCredentialStatus(c, listResp.EffectiveStatus[c.ID], now)})
	}
	return views, 0
}

func cmdConnectAgentStatus(serviceName, credentialID string, argv []string, ops serviceOps) int {
	profile := ""
	asJSON := false
	for i := 0; i < len(argv); i++ {
		switch {
		case argv[i] == "--json":
			asJSON = true
		case argv[i] == "--profile" || strings.HasPrefix(argv[i], "--profile="):
			v, ok := mcpFlagValue(argv, &i, "profile")
			if !ok {
				return apperr.ExitCLIValidation
			}
			profile = v
		default:
			fmt.Fprintf(os.Stderr, "connect agent: unknown flag %q\n", argv[i])
			return apperr.ExitCLIValidation
		}
	}
	target, ec := resolveServiceManagementTarget(serviceName, profile, ops)
	if ec != 0 {
		return ec
	}
	st, body, cerr := ops.mgmtCall(target.RelayURL, target.Key, target.KeyID, http.MethodGet,
		"/v1/agent/mcp-routes/"+target.RouteID+"/authz/agent-credentials/"+credentialID)
	if cerr != nil {
		fmt.Fprintf(os.Stderr, "connect agent: relay request failed: %v\n", cerr)
		return apperr.ExitRelayTLS
	}
	if st != http.StatusOK {
		fmt.Fprintf(os.Stderr, "connect agent: relay returned HTTP %d: %s\n", st, strings.TrimSpace(string(body)))
		return apperr.ExitInternal
	}
	var resp struct {
		Credential      authz.AgentCredential `json:"credential"`
		EffectiveStatus string                `json:"effective_status"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		fmt.Fprintln(os.Stderr, "connect agent: invalid status response")
		return apperr.ExitInternal
	}
	resp.EffectiveStatus = agentCredentialStatus(resp.Credential, resp.EffectiveStatus, time.Now().UTC())
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(resp)
		return 0
	}
	c := resp.Credential
	state := agentCredentialStatusLabel(agentCredentialStatus(c, resp.EffectiveStatus, time.Now().UTC()))
	fmt.Printf("Credential: %s\nService:    %s\nLabel:      %s\nStatus:     %s\nClient:     %s\nExpires:    %s\n",
		c.ID, serviceName, c.Label, state, c.ClientID, c.ExpiresAt.UTC().Format(time.RFC3339))
	if c.LastUsedAt != nil {
		fmt.Printf("Last used:  %s\n", c.LastUsedAt.UTC().Format(time.RFC3339))
	}
	return 0
}

func cmdConnectAgentRotate(serviceName, credentialID string, argv []string, ops serviceOps) int {
	var lifetime agentLifetimeOptions
	profile := ""
	asJSON := false
	for i := 0; i < len(argv); i++ {
		switch {
		case argv[i] == "--json":
			asJSON = true
		case argv[i] == "--ttl" || strings.HasPrefix(argv[i], "--ttl="):
			v, ok := parseAgentLifetimeFlag(argv, &i, "ttl")
			if !ok {
				return apperr.ExitCLIValidation
			}
			lifetime.TTLSeconds = v
		case argv[i] == "--days" || strings.HasPrefix(argv[i], "--days="):
			v, ok := parseAgentLifetimeFlag(argv, &i, "days")
			if !ok {
				return apperr.ExitCLIValidation
			}
			lifetime.ExpiresInDays = v
		case argv[i] == "--profile" || strings.HasPrefix(argv[i], "--profile="):
			v, ok := mcpFlagValue(argv, &i, "profile")
			if !ok {
				return apperr.ExitCLIValidation
			}
			profile = v
		default:
			fmt.Fprintf(os.Stderr, "connect agent: unknown flag %q\n", argv[i])
			return apperr.ExitCLIValidation
		}
	}
	if err := lifetime.validate(); err != nil {
		fmt.Fprintf(os.Stderr, "connect agent: %v\n", err)
		return apperr.ExitCLIValidation
	}
	target, ec := resolveServiceManagementTarget(serviceName, profile, ops)
	if ec != 0 {
		return ec
	}
	reqBytes, _ := json.Marshal(authz.AgentCredentialRotateRequest{TTLSeconds: lifetime.TTLSeconds, ExpiresInDays: lifetime.ExpiresInDays})
	st, body, cerr := ops.callMgmtBody(target.RelayURL, target.Key, target.KeyID, http.MethodPost,
		"/v1/agent/mcp-routes/"+target.RouteID+"/authz/agent-credentials/"+credentialID+"/rotate", reqBytes)
	if cerr != nil {
		fmt.Fprintf(os.Stderr, "connect agent: relay request failed: %v\n", cerr)
		return apperr.ExitRelayTLS
	}
	if st != http.StatusCreated {
		fmt.Fprintf(os.Stderr, "connect agent: relay returned HTTP %d: %s\n", st, strings.TrimSpace(string(body)))
		return apperr.ExitInternal
	}
	var resp struct {
		RotatedCredentialID string                `json:"rotated_credential_id"`
		Credential          authz.AgentCredential `json:"credential"`
		APIKey              string                `json:"api_key"`
		MCPURL              string                `json:"mcp_url"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.APIKey == "" {
		fmt.Fprintln(os.Stderr, "connect agent: invalid rotate response from relay")
		return apperr.ExitInternal
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(resp)
		return 0
	}
	fmt.Printf("Rotated credential %s -> %s for %s\n", resp.RotatedCredentialID, resp.Credential.ID, serviceName)
	fmt.Printf("Previous key is revoked immediately; active streams authenticated by it were terminated.\n\n")
	fmt.Printf("New API key:\n%s\n\n", resp.APIKey)
	fmt.Printf("Save this key securely. It will not be displayed again.\n")
	return 0
}

func cmdConnectAgentRevoke(serviceName, credentialID string, argv []string, ops serviceOps) int {
	profile := ""
	asJSON := false
	for i := 0; i < len(argv); i++ {
		switch {
		case argv[i] == "--json":
			asJSON = true
		case argv[i] == "--profile" || strings.HasPrefix(argv[i], "--profile="):
			v, ok := mcpFlagValue(argv, &i, "profile")
			if !ok {
				return apperr.ExitCLIValidation
			}
			profile = v
		default:
			fmt.Fprintf(os.Stderr, "connect agent: unknown flag %q\n", argv[i])
			return apperr.ExitCLIValidation
		}
	}
	target, ec := resolveServiceManagementTarget(serviceName, profile, ops)
	if ec != 0 {
		return ec
	}
	st, body, cerr := ops.mgmtCall(target.RelayURL, target.Key, target.KeyID, http.MethodDelete,
		"/v1/agent/mcp-routes/"+target.RouteID+"/authz/agent-credentials/"+credentialID)
	if cerr != nil {
		fmt.Fprintf(os.Stderr, "connect agent: relay request failed: %v\n", cerr)
		return apperr.ExitRelayTLS
	}
	if st != http.StatusOK {
		fmt.Fprintf(os.Stderr, "connect agent: relay returned HTTP %d: %s\n", st, strings.TrimSpace(string(body)))
		return apperr.ExitInternal
	}
	if asJSON {
		fmt.Println(strings.TrimSpace(string(body)))
		return 0
	}
	fmt.Printf("Revoked agent credential %s for service %s. Access is denied immediately.\n", credentialID, serviceName)
	return 0
}
