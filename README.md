<p align="center">
  <img src="docs/assets/ocliv-logo.jpg" alt="Ocliv MCP" width="420" />
</p>

# Ocliv

**Give remote AI clients private, persistent access to the tools you run locally.**

![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![OAuth 2.1 + PKCE](https://img.shields.io/badge/OAuth%202.1-PKCE%20S256-blueviolet)
![Outbound publisher](https://img.shields.io/badge/Publisher-Outbound--Only-success)
![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-blue)

Ocliv is a self-hosted relay and service manager for Model Context Protocol
(MCP) servers and web apps. Give a research assistant its own OAuth connection
to a local document search tool. Issue a scoped key to an unattended indexing
agent. Keep the same HTTPS address when a publisher reconnects. The publisher
dials out, so the workstation running the service needs no inbound Internet
ports.

**[Download the signed v0.1.2 prerelease](https://github.com/B-A-M-N/ocliv/releases/tag/v0.1.2)** ·
[Release notes](docs/releases/v0.1.2.md) ·
[Setup guide](docs/SETUP.md)

| What you can do | How Ocliv handles it |
| --- | --- |
| Host MCP tools persistently | Publish a local Streamable HTTP server or bridge a stdio server. Named services retain their route across reconnects and keep local lifecycle state. |
| Connect an interactive client privately | Issue a single-use enrollment for one client, with managed OAuth, PKCE and a route-bound grant. Several clients can authorize independently on the same publication. |
| Run unattended agents | Issue scoped, expiring bearer credentials for one service. Inspect, rotate or revoke an individual key from the CLI or Control Center. |
| Revoke access selectively | Revoke a connection, agent key, publisher device or publication. Authority invalidation also interrupts affected managed streams while unrelated authorized exchanges can continue. |
| Operate and recover services | Inspect transport, publication and management readiness, start or stop services, and reconcile publisher and managed backend generations. |

## Control Center

Run `ocliv ui` on the publisher. The dashboard binds to loopback and opens
with a short-lived login link. Inspect services and generation-aware status,
manage private connections and agent credentials, and view recovery state.

![Ocliv Control Center Access view with a disposable OAuth connection and agent credentials](docs/assets/control-center-access.png)

<details>
<summary>Service recovery view</summary>

![Ocliv Control Center showing service status and repair actions when systemd is unavailable](docs/assets/control-center-services.png)

</details>

Captured from the signed Linux AMD64 v0.1.2 binary in a local demonstration
environment. The records are disposable. The recovery view shows the
dashboard's response when the demo has no systemd supervisor.

## How it works

```mermaid
flowchart LR
    subgraph Clients["Remote clients"]
        H["Interactive MCP client"]
        A["Autonomous agent"]
        W["Web client"]
    end
    subgraph Edge["Relay host"]
        C["Caddy · public HTTPS"]
        R["Ocliv relay · route admission<br/>OAuth grants / agent keys / leases"]
        D[("SQLite · identities, grants<br/>and publications")]
    end
    subgraph Local["Publisher host"]
        P["Publisher · outbound Ed25519<br/>WSS + yamux"]
        U["CLI and loopback Control Center"]
        B["Local service · HTTP or stdio<br/>attached or managed backend"]
    end
    H -->|"Route-bound OAuth"| C
    A -->|"Scoped agent bearer"| C
    W -->|"Protected web tunnel"| C
    C --> R
    R --- D
    P -->|"Outbound tunnel"| R
    U -->|"Signed management requests"| R
    R -.->|"Admitted traffic over the tunnel"| P
    P -->|"Loopback or stdio"| B
    U -. "Supervisor and generation status" .-> P
```

In managed OAuth mode, the relay authenticates and authorizes requests before
forwarding and strips the client bearer from traffic sent to the backend.
For an MCP server that already owns its authorization, choose
`--auth upstream-oauth` and configure the upstream to verify its own OAuth
traffic. The [MCP hosting guide](docs/MCP-HOSTING.md) explains both modes
and the [security model](docs/SECURITY.md) documents their trust boundaries.

## Start here

### Relay operator

Signed binaries target **Linux AMD64 and ARM64**. Use systemd for the managed
relay and publisher setup. Native macOS and Windows service management is
not supported. Choose an ingress mode before provisioning.

| Mode | DNS and TLS | Use it for |
| --- | --- | --- |
| `wildcard` (default) | Wildcard DNS and one DNS-01 wildcard certificate | Protected web and WebSocket subdomains as well as MCP |
| `single-host` | One public hostname with a trusted TLS certificate | MCP routes on `/r/<route-id>/mcp` without wildcard DNS |

Fetch the installer from the tagged source and pin the prerelease explicitly.
GitHub's `latest` release endpoint skips prereleases.

```sh
curl -fsSLo install-relay.sh https://raw.githubusercontent.com/B-A-M-N/ocliv/v0.1.2/packaging/install/install-relay.sh
sh install-relay.sh --version v0.1.2 --min-sequence 1019 --dir /usr/local/bin
sudo ocliv setup --auto --edge single-host --hostname relay.example.com --acme-email operator@example.com
```

For wildcard ingress, follow the setup guide's DNS-01 provider steps. See the
[relay setup guide](docs/SETUP.md) for public DNS, certificates and Caddy.

### Publisher

An operator can enroll and install over SSH from the relay host.

```sh
ocliv device add operator@workstation --install
```

If your operator gives you a reachable relay and you cannot enroll over SSH,
use the client installer and the interactive pairing procedure. The client
installer obtains the signed binary served by **that relay**, so the operator
controls which sequence is installed.

```sh
curl -fsSLo install-client.sh https://raw.githubusercontent.com/B-A-M-N/ocliv/v0.1.2/packaging/install/install-client.sh
sh install-client.sh https://relay.example.com
ocliv pair https://relay.example.com
```

Start your local MCP server, then publish it and inspect its status.

```sh
ocliv host mcp 8765 --name tools
ocliv status tools
ocliv mcp url tools
ocliv ui
```

For a tool that runs over stdio, use
`ocliv host --stdio --name tools -- ./my-mcp-server`.
For a local web app on a wildcard relay, use
`ocliv host http 3000 --name app`.
See [publishing and service names](docs/MCP-HOSTING.md)
and [publisher setup](docs/FOR_BEGINNERS.md).

### Interactive MCP client

Create a private connection for each client rather than sharing an enrollment.

```sh
ocliv connect tools --label research-assistant
ocliv connect list tools
```

Copy the enrollment URL into the client's MCP connection settings and complete
its browser OAuth flow. Treat the URL as sensitive and single-use. Use
`ocliv connect reauthorize tools CONNECTION_ID` to issue replacement
authorization, or `ocliv connect revoke tools CONNECTION_ID` to retire it.
The [ChatGPT and Gemini guide](docs/CONNECTING-CHATGPT-AND-GEMINI.md) covers
provider-specific registration, including fixed-redirect clients.

### Autonomous agent

```sh
ocliv connect agent create tools --label scheduled-indexer --ttl 3600
ocliv connect agent list tools
```

Store the credential shown at creation in the agent's secret store. Configure
the agent to send it as an HTTP bearer to the canonical MCP URL shown by
`ocliv mcp url tools`. Rotate or revoke a particular credential with
`ocliv connect agent rotate tools CREDENTIAL_ID` or
`ocliv connect agent revoke tools CREDENTIAL_ID`.

## Run and recover services

Use `ocliv status tools` and `ocliv mcp check tools` to inspect the
selected service. A reachable route does not establish authenticated MCP
readiness. Ocliv tracks publisher and managed backend configuration
generations and reports readiness evidence for the current generation.
`ocliv stop tools` pauses the publication, and `ocliv start tools` resumes
it. For a managed service with a legacy backend launcher, preview the repair:

```sh
ocliv service reconcile tools --repair-backend --json
```

Review the instance-specific override and current revision. The
[operator guide](docs/OPERATOR.md) covers guarded repair, service recovery,
and forward-only backup and restore.

## Choose your integration

| Client or operator | Start here |
| --- | --- |
| **ChatGPT** | Use a private connection URL from **Access & Connections** in the Control Center or from `ocliv connect tools`. For the canonical URL and exact redirect trust workflow, follow the [ChatGPT setup guide](docs/CONNECTING-CHATGPT-AND-GEMINI.md#part-1-registering-an-mcp-server-with-chatgpt). |
| **Gemini and Google Connected Apps** | Use **Connect Gemini** in the Control Center or provision a confidential client with `ocliv connect google`. Use the provider's exact callback URL and handle the one-time client secret privately. See the [Gemini setup guide](docs/CONNECTING-CHATGPT-AND-GEMINI.md#part-2-registering-an-mcp-server-with-gemini-google). |
| **Other MCP clients** | Use an independent private enrollment with an OAuth-capable Streamable HTTP client. For headless requests, use the canonical MCP endpoint and a scoped agent bearer credential. See [MCP hosting](docs/MCP-HOSTING.md). |
| **Operator automation** | Use the CLI, the loopback Control Center, or the local stdio management adapter. Use [Skybridge](integrations/skybridge/README.md) for hosted MCP management with its own authorization policy. |
| **ChatGPT plugin template** | Package the [plugin template](integrations/chatgpt-plugin/README.md) for a specific qualified public endpoint. |

The provider guides describe the workflows Ocliv implements. Actual
interoperability depends on the provider and deployment. The
[qualification guide](docs/qualification/CURRENT.md) tracks the separate
checks with official clients, including authorization, discovery, tool
execution, reconnect and revocation.

## Signed release and V29 upgrades

Sequence **1019** uses database schema **V29**. Before upgrading an existing
relay, validate a fresh backup and rehearse migration on an isolated copy.
Schema recovery is forward-only. Keep the existing publication, enrollment
and credential state when changing executables. See the
[relay cutover guidance](docs/qualification/R31-OPERATIONAL-CUTOVER.md).

The Ed25519-signed manifest binds the exact Git commit, release version,
sequence, Linux binaries and CycloneDX SBOM. The SBOM identifies the root
module version and exact source tree and records Go dependency relationships.
The release checks include a Go vulnerability scan and separate production and
development dependency audits for Skybridge.

From a trusted Ocliv checkout with the complete bundle downloaded, verify it
offline. Replace the bundle directory with your download location.

```sh
python3 scripts/qualification/verify-promotion-evidence.py --purpose artifact \
  --bundle ./release-bundle --commit 4973ce796ac66bfe6d30cd20c8d03d741b56bf0c
```

See [release verification](docs/releases/VERIFICATION.md) for the trust
registry and how to verify the bytes served by GitHub.

## Development and documentation

The Go project requires Go 1.26+. From a source checkout:

```sh
go build -trimpath -o dist/ocliv ./cmd/ocliv
go test ./... -count=1 -timeout=420s
```

- [Beginner's manual](docs/FOR_BEGINNERS.md)
- [Relay setup](docs/SETUP.md) · [Home hosting](docs/HOME-HOST.md) · [VPS deployment](docs/VPS.md)
- [Operator guide](docs/OPERATOR.md) · [MCP hosting](docs/MCP-HOSTING.md)
- [Security model](docs/SECURITY.md) · [Wire protocol](docs/PROTOCOL.md)

## Origin

Ocliv was originally developed as a Meta hackathon project exploring secure infrastructure for connecting local AI tools and MCP services to remote AI clients. It has since evolved into a broader self-hosted publishing and authorization platform.

---

## License

Ocliv is licensed under the **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)** — see [LICENSE](LICENSE).

Organizations that do not wish to comply with `AGPL-3.0-only` obligations may obtain a separate commercial license; see [LICENSING.md](LICENSING.md). The Ocliv name and logo are reserved trademarks; see [TRADEMARKS.md](TRADEMARKS.md). For contributor guidelines and CLA terms, see [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Acknowledgments & Independence

Ocliv is an independently developed project. Access to AI inference through [FreeInference.org](https://freeinference.org/) played an important role in its development, and I am grateful for that support.

Ocliv's design, implementation, and publication remain the responsibility of its author. FreeInference.org did not sponsor, commission, direct, review, or endorse the project.

FreeInference.org makes AI infrastructure more accessible to independent developers and researchers. If Ocliv has been useful to you, please consider supporting their work through the donation options on their website.
