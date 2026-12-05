package install

import _ "embed"

// ClientBootstrapScript holds the exact canonical install-client.sh bytes
// bundled with this Ocliv binary so `ocliv device add --install` streams the
// matching, release-bound bootstrap script over SSH stdin rather than fetching
// an external script with a potentially mismatched argument contract (OCL-R3-001).
//
//go:embed install-client.sh
var ClientBootstrapScript []byte
