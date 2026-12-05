package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/B-A-M-N/ocliv/internal/apperr"
)

func cmdServicePending(argv []string, ops serviceOps) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv service pending NAME [--json]")
		return apperr.ExitCLIValidation
	}
	name := argv[0]
	jsonOut := false
	for _, a := range argv[1:] {
		if a == "--json" {
			jsonOut = true
		} else {
			fmt.Fprintf(os.Stderr, "unknown flag %q\n", a)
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
		fmt.Fprintf(os.Stderr, "unknown service %q\n", name)
		return apperr.ExitCLIValidation
	}
	k, keyID, err := loadKeyForProfile(rec.Profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "not enrolled in profile %q: run `ocliv login` first\n", rec.Profile)
		return apperr.ExitAuth
	}
	relayURL := rec.RelayURL
	if relayURL == "" {
		relayURL = agentRelayURLForProfile(rec.Profile)
	}
	foundID, _, found, rerr := resolveRelayPublication(relayURL, k, keyID, rec, ops)
	if rerr != nil {
		fmt.Fprintf(os.Stderr, "service pending: %v\n", rerr)
		return apperr.ExitCLIValidation
	}
	if !found {
		fmt.Fprintf(os.Stderr, "service pending: no publication found for %q\n", name)
		return apperr.ExitInternal
	}
	pubID := foundID
	st, body, callErr := ops.mgmtCall(relayURL, k, keyID, http.MethodGet, "/v1/agent/mcp-routes/"+pubID+"/authz/pending")
	if callErr != nil {
		fmt.Fprintf(os.Stderr, "service pending: %v\n", callErr)
		return apperr.ExitRelayTLS
	}
	if st != http.StatusOK {
		fmt.Fprintf(os.Stderr, "service pending: relay returned %d: %s\n", st, strings.TrimSpace(string(body)))
		return apperr.ExitAuth
	}
	if jsonOut {
		fmt.Println(string(body))
		return apperr.ExitOK
	}
	var out struct {
		Pending []struct {
			ClientID     string `json:"client_id"`
			Name         string `json:"name"`
			RedirectURIs string `json:"redirect_uris"`
			Status       string `json:"status"`
		} `json:"pending"`
		PendingTransactions []struct {
			Challenge   string `json:"challenge"`
			ClientID    string `json:"client_id"`
			ClientName  string `json:"client_name"`
			RedirectURI string `json:"redirect_uri"`
			ExpiresAt   string `json:"expires_at"`
		} `json:"pending_transactions"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		fmt.Fprintln(os.Stderr, "invalid relay response")
		return apperr.ExitInternal
	}
	if len(out.PendingTransactions) == 0 && len(out.Pending) == 0 {
		fmt.Println("no pending authorization requests")
		return apperr.ExitOK
	}
	for _, tx := range out.PendingTransactions {
		fmt.Printf("tx %s  client=%s name=%q redirect=%s expires=%s\n", tx.Challenge, tx.ClientID, tx.ClientName, tx.RedirectURI, tx.ExpiresAt)
	}
	for _, p := range out.Pending {
		fmt.Printf("client %s  name=%q status=%s redirects=%s\n", p.ClientID, p.Name, p.Status, p.RedirectURIs)
	}
	if len(out.PendingTransactions) > 0 {
		fmt.Printf("Approve without pairing secrets: ocliv service approve %s\n", name)
	}
	return apperr.ExitOK
}

func isInteractiveStdin() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func cmdServiceApprove(argv []string, ops serviceOps) int {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ocliv service approve NAME --challenge ID [--deny] [--json]")
		fmt.Fprintln(os.Stderr, "       ocliv service approve NAME [--json]                       (inspect pending / interactive confirm)")
		fmt.Fprintln(os.Stderr, "       ocliv service approve NAME --legacy-pairing --client ID   (explicit legacy pairing fallback)")
		fmt.Fprintln(os.Stderr, "       ocliv service approve NAME --direct --client ID           (explicit direct operator grant)")
		return apperr.ExitCLIValidation
	}
	name := argv[0]
	var clientID, challengeID string
	var direct, legacyPairing, deny, jsonOut bool
	for i := 1; i < len(argv); i++ {
		switch {
		case argv[i] == "--client" || strings.HasPrefix(argv[i], "--client="):
			v, ok := mcpFlagValue(argv, &i, "client")
			if !ok {
				return apperr.ExitCLIValidation
			}
			clientID = v
		case argv[i] == "--challenge" || strings.HasPrefix(argv[i], "--challenge="):
			v, ok := mcpFlagValue(argv, &i, "challenge")
			if !ok {
				return apperr.ExitCLIValidation
			}
			challengeID = v
		case argv[i] == "--deny":
			deny = true
		case argv[i] == "--direct":
			direct = true
		case argv[i] == "--legacy-pairing":
			legacyPairing = true
		case argv[i] == "--json":
			jsonOut = true
		default:
			fmt.Fprintf(os.Stderr, "unknown flag %q\n", argv[i])
			return apperr.ExitCLIValidation
		}
	}
	// Reject conflicting authorization flags fail-closed.
	if challengeID != "" && (clientID != "" || direct || legacyPairing) {
		fmt.Fprintln(os.Stderr, "service approve: --challenge cannot be combined with --client, --direct, or --legacy-pairing")
		return apperr.ExitCLIValidation
	}
	if direct && legacyPairing {
		fmt.Fprintln(os.Stderr, "service approve: --direct and --legacy-pairing are mutually exclusive")
		return apperr.ExitCLIValidation
	}
	if deny && (clientID != "" || direct || legacyPairing) {
		fmt.Fprintln(os.Stderr, "service approve: --deny applies only to transaction-bound --challenge approval")
		return apperr.ExitCLIValidation
	}
	if (direct || legacyPairing) && clientID == "" {
		fmt.Fprintln(os.Stderr, "service approve: --direct and --legacy-pairing require --client <CLIENT_ID>")
		return apperr.ExitCLIValidation
	}
	if clientID != "" && !direct && !legacyPairing {
		fmt.Fprintln(os.Stderr, "service approve: --client requires explicit --legacy-pairing or --direct; for canonical native approval use `ocliv service approve NAME --challenge ID`")
		return apperr.ExitCLIValidation
	}

	store, err := openServices()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return apperr.ExitInternal
	}
	rec, ok, err := store.Get(name)
	if err != nil || !ok {
		fmt.Fprintf(os.Stderr, "unknown service %q\n", name)
		return apperr.ExitCLIValidation
	}
	k, keyID, err := loadKeyForProfile(rec.Profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "not enrolled in profile %q: run `ocliv login` first\n", rec.Profile)
		return apperr.ExitAuth
	}
	relayURL := rec.RelayURL
	if relayURL == "" {
		relayURL = agentRelayURLForProfile(rec.Profile)
	}
	foundID, _, found, rerr := resolveRelayPublication(relayURL, k, keyID, rec, ops)
	if rerr != nil {
		fmt.Fprintf(os.Stderr, "service approve: %v\n", rerr)
		return apperr.ExitCLIValidation
	}
	if !found {
		fmt.Fprintf(os.Stderr, "service approve: no publication found for %q\n", name)
		return apperr.ExitInternal
	}
	pubID := foundID

	// Canonical native Ocliv default: transaction-bound operator approval over
	// the Ed25519-signed management channel. Never fall back silently into
	// legacy pairing-secret issuance and never silently auto-approve an
	// unconfirmed transaction in non-interactive mode.
	if challengeID == "" && !direct && !legacyPairing {
		if deny {
			fmt.Fprintln(os.Stderr, "service approve: --deny requires an explicit --challenge <ID>")
			return apperr.ExitCLIValidation
		}
		st, body, callErr := ops.mgmtCall(relayURL, k, keyID, http.MethodGet, "/v1/agent/mcp-routes/"+pubID+"/authz/pending")
		if callErr != nil || st != http.StatusOK {
			fmt.Fprintf(os.Stderr, "service approve: could not list pending authorizations\n")
			return apperr.ExitRelayTLS
		}
		var out struct {
			PendingTransactions []struct {
				Challenge   string `json:"challenge"`
				ClientID    string `json:"client_id"`
				ClientName  string `json:"client_name"`
				RedirectURI string `json:"redirect_uri"`
				Scope       string `json:"scope"`
				ExpiresAt   string `json:"expires_at"`
			} `json:"pending_transactions"`
		}
		if json.Unmarshal(body, &out) != nil {
			fmt.Fprintln(os.Stderr, "service approve: invalid relay response")
			return apperr.ExitInternal
		}
		if len(out.PendingTransactions) == 0 {
			if jsonOut {
				b, _ := json.MarshalIndent(map[string]any{
					"status":      "AWAITING_AUTHORIZATION_REQUEST",
					"service":     name,
					"route_id":    pubID,
					"next_action": "Start OAuth from the MCP client.",
				}, "", "  ")
				fmt.Println(string(b))
			} else {
				fmt.Printf("status: AWAITING_AUTHORIZATION_REQUEST (service=%s route=%s)\n", name, pubID)
				fmt.Println("Next: Start OAuth from the MCP client, then run `ocliv service approve " + name + " --challenge <ID>`.")
			}
			return apperr.ExitOK
		}
		if len(out.PendingTransactions) == 1 && isInteractiveStdin() && !jsonOut {
			tx := out.PendingTransactions[0]
			fmt.Printf("Pending authorization transaction:\n")
			fmt.Printf("  Challenge:    %s\n", tx.Challenge)
			fmt.Printf("  Client:       %s (%s)\n", tx.ClientName, tx.ClientID)
			fmt.Printf("  Route:        %s (%s)\n", name, pubID)
			fmt.Printf("  Redirect URI: %s\n", tx.RedirectURI)
			fmt.Printf("  Scopes:       %s\n", tx.Scope)
			fmt.Printf("  Expires:      %s\n", tx.ExpiresAt)
			fmt.Printf("Approve this exact transaction? [y/N]: ")
			ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			ans = strings.ToLower(strings.TrimSpace(ans))
			if ans != "y" && ans != "yes" {
				fmt.Println("cancelled (transaction left pending)")
				return apperr.ExitOK
			}
			challengeID = tx.Challenge
		} else {
			if jsonOut {
				b, _ := json.MarshalIndent(map[string]any{
					"status":               "CHALLENGE_REQUIRED",
					"service":              name,
					"route_id":             pubID,
					"pending_transactions": out.PendingTransactions,
					"next_action":          "Re-run with explicit --challenge <ID> matching the browser authorization screen.",
				}, "", "  ")
				fmt.Println(string(b))
			} else {
				fmt.Fprintf(os.Stderr, "service approve: explicit --challenge <ID> required (%d pending transaction(s)):\n", len(out.PendingTransactions))
				for _, tx := range out.PendingTransactions {
					fmt.Fprintf(os.Stderr, "  %s  client=%s name=%q redirect=%s scope=%q\n", tx.Challenge, tx.ClientID, tx.ClientName, tx.RedirectURI, tx.Scope)
				}
				fmt.Fprintf(os.Stderr, "Run: ocliv service approve %s --challenge <ID>\n", name)
			}
			return apperr.ExitCLIValidation
		}
	}

	if challengeID != "" {
		action := "approve"
		if deny {
			action = "deny"
		}
		path := "/v1/agent/mcp-routes/" + pubID + "/authz/consents/" + challengeID + "/" + action
		st, body, callErr := ops.mgmtCall(relayURL, k, keyID, http.MethodPost, path)
		if callErr != nil {
			fmt.Fprintf(os.Stderr, "service approve: %v\n", callErr)
			return apperr.ExitRelayTLS
		}
		if st != http.StatusOK {
			fmt.Fprintf(os.Stderr, "service approve: relay returned %d: %s\n", st, strings.TrimSpace(string(body)))
			return apperr.ExitAuth
		}
		var res struct {
			Challenge string `json:"challenge"`
			ClientID  string `json:"client_id"`
			Decision  string `json:"decision"`
			RouteID   string `json:"route_id"`
		}
		if err := json.Unmarshal(body, &res); err != nil {
			fmt.Fprintln(os.Stderr, "invalid relay consent decision response")
			return apperr.ExitInternal
		}
		wantDecision := "approved"
		if deny {
			wantDecision = "denied"
		}
		if res.Challenge != challengeID || res.Decision != wantDecision || res.ClientID == "" || (res.RouteID != "" && res.RouteID != pubID) {
			fmt.Fprintf(os.Stderr, "service approve: relay decision response mismatch (got challenge=%q decision=%q client=%q route=%q)\n",
				res.Challenge, res.Decision, res.ClientID, res.RouteID)
			return apperr.ExitInternal
		}
		stage := "AWAITING_BROWSER_COMPLETION"
		nextAction := "Return to the browser consent page if it does not redirect automatically; verify connection with `ocliv mcp check`."
		if deny {
			stage = "OPERATOR_DENIED"
			nextAction = "Authorization request denied; client will receive access_denied."
		}
		if jsonOut {
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err == nil {
				payload["stage"] = stage
				payload["operator_decision_committed"] = true
				payload["next_action"] = nextAction
				if outBytes, merr := json.Marshal(payload); merr == nil {
					fmt.Println(string(outBytes))
					return apperr.ExitOK
				}
			}
			fmt.Println(string(body))
			return apperr.ExitOK
		}
		if deny {
			fmt.Printf("✓ denied authorization transaction %s for %s (client=%s, stage=%s)\n", res.Challenge, name, res.ClientID, stage)
		} else {
			fmt.Printf("✓ operator decision committed for %s (tx=%s, client=%s, stage=%s)\n", name, res.Challenge, res.ClientID, stage)
			fmt.Println("  Awaiting browser redirect & client OAuth token exchange (return to the consent page if it does not complete automatically).")
		}
		return apperr.ExitOK
	}

	// Explicit legacy pairing or direct operator grant paths (only when explicitly requested).
	path := "/v1/agent/mcp-routes/" + pubID + "/authz/approve/" + clientID
	if direct {
		path = "/v1/agent/mcp-routes/" + pubID + "/authz/approve-direct/" + clientID
	}
	st, body, callErr := ops.mgmtCall(relayURL, k, keyID, http.MethodPost, path)
	if callErr != nil {
		fmt.Fprintf(os.Stderr, "service approve: %v\n", callErr)
		return apperr.ExitRelayTLS
	}
	if st != http.StatusOK {
		fmt.Fprintf(os.Stderr, "service approve: relay returned %d: %s\n", st, strings.TrimSpace(string(body)))
		return apperr.ExitAuth
	}
	if jsonOut {
		fmt.Println(string(body))
		return apperr.ExitOK
	}
	var res struct {
		ClientID      string `json:"client_id"`
		PairingSecret string `json:"pairing_secret"`
		Direct        bool   `json:"direct"`
	}
	if err := json.Unmarshal(body, &res); err != nil || (!direct && res.PairingSecret == "") {
		fmt.Fprintln(os.Stderr, "invalid relay approve response")
		return apperr.ExitInternal
	}
	if direct || res.Direct {
		fmt.Printf("✓ approved client %s for %s (route=%s, direct; pairing bypassed)\n", res.ClientID, name, pubID)
		return apperr.ExitOK
	}
	fmt.Printf("✓ approved client %s for %s (route=%s, legacy pairing)\n", res.ClientID, name, pubID)
	fmt.Printf("Pairing secret (single-use; enter in consent form):\n%s\n", res.PairingSecret)
	return apperr.ExitOK
}
