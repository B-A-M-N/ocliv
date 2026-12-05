// Exercise the authenticated grant scopes API for isolated qualification.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/B-A-M-N/ocliv/internal/control"
	"github.com/B-A-M-N/ocliv/internal/identity"
)

func update() error {
	if len(os.Args) != 6 {
		return fmt.Errorf("expected fixture relay, key path, route, client, scopes")
	}
	relay, err := url.Parse(os.Args[1])
	if err != nil || relay.User != nil || relay.Path != "" || relay.RawQuery != "" || relay.Fragment != "" {
		return fmt.Errorf("expected an isolated relay origin")
	}
	keyPath := filepath.Clean(os.Args[2])
	fixture := relay.Scheme == "http" && relay.Hostname() == "127.0.0.1" && relay.Port() != "" &&
		strings.Contains(keyPath, "/ocliv-qual-work-")
	stage := os.Getenv("OCLIV_QUAL_STAGING_ROOT")
	relativeKey, relErr := filepath.Rel(stage, keyPath)
	candidate := relay.Scheme == "https" && relay.Hostname() != "" &&
		relay.String() == os.Getenv("OCLIV_QUAL_CANDIDATE_ORIGIN") &&
		filepath.IsAbs(stage) && stage != "/" && relErr == nil &&
		strings.HasPrefix(relativeKey, "r31-boundary-") &&
		strings.ContainsRune(relativeKey, filepath.Separator)
	if (!fixture && !candidate) || filepath.Base(keyPath) != "agent.key" {
		return fmt.Errorf("expected an isolated relay and its disposable qualifier key")
	}
	id := regexp.MustCompile("^[a-zA-Z0-9_-]+$")
	if !id.MatchString(os.Args[3]) || !id.MatchString(os.Args[4]) {
		return fmt.Errorf("invalid fixture route or client")
	}
	key, err := identity.Load(keyPath)
	if err != nil {
		return err
	}
	client, err := control.NewClient(relay.String(), key, "key-"+string(key.ID()))
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string][]string{"allowed_scopes": strings.Fields(os.Args[5])})
	if err != nil {
		return err
	}
	endpoint := "/v1/agent/mcp-routes/" + os.Args[3] + "/authz/grants/" + os.Args[4] + "/scopes"
	status, _, err := client.CallBody(http.MethodPut, endpoint, body)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("grant scope change returned HTTP %d", status)
	}
	return nil
}

func main() {
	if err := update(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
