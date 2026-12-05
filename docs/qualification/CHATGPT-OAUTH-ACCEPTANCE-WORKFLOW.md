# Official client acceptance

Use a signed candidate and an isolated MCP publication on trusted public
ingress. Record the exact running executable, signed manifest digest and
publication ID privately. Give each official client an independent connection.

1. In the official ChatGPT client, complete OAuth, list tools, call a harmless
   tool, refresh or reconnect, revoke the connection and confirm denial.
2. Repeat with the official Gemini client. Record each client's own route,
   grant and lifecycle event identifiers without saving tokens.
3. Directly observe bearer containment at an instrumented isolated upstream.
4. Run the rendered Control Center against the candidate profile. Inspect a
   connection, reauthorize or rotate it, revoke it and inspect recovery state.
   Use `ocliv ui --port 18779 --no-browser` and open the single-use loopback
   URL. For a remote dashboard, forward that port privately over SSH.
5. Run `scripts/qualification/observe-offlan-tls.py --help` for the independent
   public-network test. Use the candidate's actual Caddy configuration, route,
   and signed bundle. Obtain the deployment and independent public source IPs
   separately. On the independent network, supply a disposable agent
   credential at the hidden prompt, then revoke it when finished.

## Receipt and verifier contract

The verifier accepts TLS and ChatGPT OAuth receipts at version 2. The TLS evidence includes the actual candidate Caddyfile hash, canonical origin, off-LAN test host, and a publicly routable source IP distinct from the deployment LAN egress IP. Record the peer verification result and SANs. The exact route must return 401 without credentials and a validated MCP initialize response with credentials. Wildcard deployments also need a separately verified wildcard lease hostname and TLS peer observation. Single-host deployments need the canonical `/r/<route-id>/mcp` path.

Pass the actual deployed candidate Caddyfile using `--edge-config`, the intended candidate hostname using `--edge-origin`, and its directly configured candidate upstream using `--edge-proxy-target`. The verifier derives the topology and configuration digest from that file and requires the TLS receipt origin and digest to match these independent inputs. A single-host site with an explicit DNS hostname can use Caddy automatic HTTPS; an `issuer acme` directive is not required. The intended site must be explicit at top level, directly proxy to the selected candidate target, and not rely on an imported site block or globally disabled automatic HTTPS. Wildcard mode still requires an active DNS-01 stanza. Do not pass a generated example or a Caddyfile from a different deployment. The topology is not selected by the receipt.

The OAuth receipt's `evidence.lifecycle` must contain `authorization`, `tools_list`, `tools_call`, `refresh`, and `revocation` records. Each record carries the same observed `client_id`, `route_id`, and `grant_id`, plus a distinct `event_id`. Refresh records `reconnected: true`; revocation records `denied_after_revoke: true`. This links the asserted stages to one client authorization lifecycle without storing tokens or secrets.

The external agent receipt is version 2 and requires structured `active_stream_revocation` evidence: a source-receipt SHA-256, candidate commit and binary hash, exchange/credential identifiers, revocation and termination timestamps, the held stream's HTTP status and client-observed termination error, an incomplete-response marker, and a successful unrelated stream response. The verifier checks the structured observations as well as the summary boolean. The old version-1 receipt does not satisfy this contract.

Use `--purpose promotion` to check pre-promotion receipts. Use `--purpose operational` with the official Gemini, rendered Control Center and runtime convergence receipts and the observed deployed hostname in `--deployment-origin`. The pre-promotion TLS and ChatGPT checks bind to the candidate hostname in `--edge-origin`. The deployed receipts must share one deployment instance and the verified release identity. Each invocation emits its selected purpose and verdict.

For deployed convergence, supply `--expected-runtime-inventory` and `--runtime-proofs-dir` with the version-2 convergence receipt. Prepare the expected inventory from authorized deployment configuration before capturing observed state. Each component lists its ID, role, hostname, systemd manager and unit, and architecture. Use `relay` for the relay ID and choose stable IDs for at least two publishers and one managed backend. Include every component required by the authorized deployment inventory. The relay entry identifies its existing loopback `health_url`. Publisher and backend entries also identify the expected service, profile, publication ID and URL, and desired generation. The top-level version-1 inventory records one deployment ID and deployed hostname.

Run `collect-runtime-convergence.py capture` on each host with the same inventory and signed bundle. For each local publisher or backend, pass its original runtime evidence path through `--proof COMPONENT=FILE`. The collector reads the existing systemd and process identities, runs readiness checks, and copies the original proof bytes to a private output directory. Run `collect-runtime-convergence.py assemble` with one `--host-capture` per expected host and use the resulting `convergence.json` and its sibling proofs. Mixed signed binaries can be recorded using `--compatible-bundle` during capture. Their assembled disposition is `mixed_versions` and exits nonzero for convergence.
