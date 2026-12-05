<p align="center">
  <img src="docs/assets/ocliv-logo.jpg" alt="Ocliv MCP" width="420" />
</p>

# Ocliv

**Securely connect local MCP tools and web services to remote AI clients without exposing the machine running them.**

![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![Pure Go](https://img.shields.io/badge/CGO-disabled-4c1)
![OAuth 2.1 + PKCE](https://img.shields.io/badge/OAuth%202.1-PKCE%20S256-blueviolet)
![Architecture](https://img.shields.io/badge/Publisher-Outbound--Only-success)
![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-blue)

Ocliv is a self-hosted secure tunnel and MCP publishing platform that turns local services into persistent HTTPS endpoints without exposing inbound ports on the machine running them. It combines outbound-only tunnels, durable service identities, managed OAuth for MCP, and immediate revocation behind one CLI.

Run a local web app or MCP server, publish it with `ocliv host`, and get a stable HTTPS endpoint through infrastructure you control. Ocliv handles TLS, authenticated publisher tunnels, OAuth client authorization, service persistence, recovery, and revocation without requiring Cloudflare Tunnel, ngrok, Auth0, or another mandatory hosted control plane.

```sh
# 1. On the relay host — enroll a publisher machine over SSH (no code copying):
ocliv device add operator@workstation --install

# 2. On the publisher machine — host a local MCP server with ChatGPT trusted:
ocliv host mcp 8765 --name tools --trust chatgpt

# 3. Inspect everything in one control panel:
ocliv status
```

```text
Service: tools
Local:   http://127.0.0.1:8765/mcp
Public:  https://relay.example.com/r/abc123/mcp

Persistence:     configured
Reboot recovery: verified
Connection:      connected
Route:           active
Authentication:  managed OAuth
Trusted clients: ChatGPT

Ready.
```

---

## Platform Support

| Component | Linux | macOS | Windows |
|---|---:|---:|---:|
| Relay (`ocliv setup` / `ocliv relay serve`) | ✅ Supported | — | — |
| Persistent publisher (`ocliv host`) | ✅ Supported | — | — |
| Signed release binaries | `amd64` / `arm64` | — | — |

Ocliv `v0.1` targets `systemd`-based Linux systems (`linux/amd64` and `linux/arm64`). Native `launchd` and Windows Service persistence are not currently supported.

---

## Why Ocliv?

Most tunneling tools solve connectivity. Hosting Model Context Protocol (MCP) servers introduces a harder set of problems:

- The local machine should **not** accept inbound Internet connections.
- Public MCP endpoints need **OAuth 2.1** rather than anonymous exposure.
- A service must keep the **same public identity** across restarts, reboots, and reconnects.
- Authorization must be **revocable immediately**—per client, per trust policy, per route, or per device key.
- External OAuth bearer tokens should **never reach** the local MCP process.
- Self-hosting should **not** depend on another mandatory SaaS control plane or external IdP.

Ocliv treats all of those as one unified lifecycle rather than a pile of unrelated tools.

---

## What Makes Ocliv Different

- **Outbound-only publisher architecture:** Publishers dial out to the relay over Ed25519-authenticated `WSS` + `yamux`. Zero inbound listening sockets, zero router port forwarding on publisher machines.
- **Built-in OAuth 2.1 for MCP:** Dynamic Client Registration (RFC 7591), PKCE S256, route-bound resource indicators (RFC 8707), rotating refresh tokens, and route-scoped exact-redirect trust policies (`--trust chatgpt` or `--redirect-uri`).
- **External bearer stripping:** The relay validates and strips client OAuth bearer tokens at the edge before forwarding requests to your local MCP server.
- **Stable service & publication identity:** Named services (`--name`) preserve their public route URL across daemon restarts, reboots, and network drops, managed via user-level `systemd`.
- **Immediate, layered revocation:** Instantly revoke an OAuth client (`ocliv revoke client`), a route trust policy (`ocliv untrust`), a hosted service (`ocliv stop` / `ocliv remove`), or a publisher device key (`ocliv device revoke`).
- **Hardened state & supply chain:** Single-binary pure-Go relay backed by SQLite (WAL) with forward-only migrations, rollback-guarded backups/restores, and Ed25519-signed self-updates (`ocliv update`).

---

## How It Works

```text
  ChatGPT / MCP Client / Browser
                │
                │  HTTPS + OAuth 2.1 (PKCE S256)
                ▼
      ┌────────────────────┐
      │    Ocliv Relay     │  Caddy TLS · Ed25519 · OAuth 2.1 · SQLite
      └─────────▲──────────┘
                │
                │  Outbound-only authenticated WSS + yamux
                │  (No inbound port on publisher)
      ┌─────────┴──────────┐
      │  Ocliv Publisher   │  Zero inbound listening sockets
      └─────────┬──────────┘
                │
                │  127.0.0.1 / stdio
                ▼
       Local MCP / Web App
```

```mermaid
flowchart TB
    Client["ChatGPT / MCP Client / Browser"]
    Relay["Ocliv Relay\n(Caddy TLS · OAuth 2.1 · SQLite)"]
    Pub["Ocliv Publisher\n(No inbound port on publisher)"]
    Local["Local MCP Server / Web App\n(127.0.0.1 or stdio)"]

    Client -- "HTTPS + OAuth 2.1 (PKCE)" --> Relay
    Pub -- "Outbound WSS + yamux (Ed25519)" --> Relay
    Pub -- "localhost / stdio (bearer stripped)" --> Local
```

---

## Two Machine Roles (Read First)

Before installing, know which role applies to the machine in front of you:

- **Relay:** The Linux host (VPS or home server forwarding TCP 443) that terminates public HTTPS and OAuth 2.1. One relay serves multiple publishers and services.
- **Publisher:** The machine running your local MCP servers or web apps. Publishers connect **outbound** to the relay over Ed25519-authenticated WSS — they never need router port forwarding or inbound firewall rules.
- **Same machine?** Yes — a single Linux host can run both the relay (as the `ocliv` system service) and an unprivileged publisher user.

## Quick Start

Choose the starting point that matches where you are:

### Path A — I'm setting up my first relay

1. **Install `ocliv` (least-privilege, version-pinned):** Downloads and verifies the Ed25519 manifest signature, monotonic `release_sequence` anti-rollback, and SHA-256 **without root**, elevating via `sudo` only for the final atomic install into `/usr/local/bin` — no Go, Git, or Docker required:

```sh
# Inspect or pin a specific release tag (e.g. v0.1.1):
curl -fsSL https://raw.githubusercontent.com/B-A-M-N/ocliv/v0.1.1/packaging/install/install-relay.sh -o install-relay.sh
sh install-relay.sh --version v0.1.1 --dir /usr/local/bin
ocliv version
```

> **Supply-chain note:** Signature verification inside a freshly fetched bootstrap script is only as trustworthy as the channel used to fetch that script. For maximum supply-chain assurance, inspect `install-relay.sh` or verify `release-manifest.json` + `release-manifest.json.sig` directly against the offline Ed25519 trust root in `internal/installer/release-trust.json` before executing.

Or download `ocliv-linux-amd64` / `ocliv-linux-arm64` directly from [GitHub Releases](https://github.com/B-A-M-N/ocliv/releases), or install from source with Go 1.26+:

```sh
go install github.com/B-A-M-N/ocliv/cmd/ocliv@latest
```

2. **Provision the relay** (`sudo ocliv setup` — defaults to `wildcard` mode; use `--edge single-host` for MCP-only relays without wildcard DNS).
3. **Enroll your publisher machine** (`ocliv device add user@workstation --install`, or `ocliv device add --local` on the same host).
4. **Publish a service** (`ocliv host mcp 8765 --name tools --trust chatgpt`).

### Path B — I already have access to an Ocliv relay

You do **not** need to configure DNS, ACME, or Caddy. Just install the client, enroll, and publish:

```sh
# 1. Install the signed client binary (verified against the embedded release trust root; or have the relay operator run `ocliv device add user@host --install`):
curl -fsSL https://raw.githubusercontent.com/B-A-M-N/ocliv/v0.1.1/packaging/install/install-client.sh -o install-client.sh
sh install-client.sh https://relay.example.com

# 2. Pair with the relay (or skip if enrolled via SSH):
ocliv pair https://relay.example.com

# 3. Publish a local MCP server or web app as your ordinary user (no sudo):
ocliv host mcp 8765 --name tools --trust chatgpt
```

### Privilege Boundaries

| Operation | Privilege |
| :--- | :--- |
| Download & verify signed release | Ordinary user |
| Install into `/usr/local/bin` | `sudo` only for final atomic move |
| Provision Caddy & relay systemd unit (`ocliv setup`) | `sudo` |
| Enroll publisher & publish services (`ocliv host`) | Ordinary user |

### 2. Provision the relay host

Publisher machines never need open ports. Your relay host needs a public IP, DNS, and Caddy + `ocliv`:

```sh
# Diagnose host prerequisites without making changes:
ocliv setup --check

# Provision relay + Caddy TLS (wildcard default):
sudo ocliv setup --auto \
  --hostname example.net \
  --dns-provider cloudflare \
  --acme-email ops@example.net
```

### 3. Enroll a publisher device

Enroll any SSH-reachable Linux machine directly from the relay host (no codes to copy):

```sh
# Remote machine over SSH (installs signed client if missing with --install):
ocliv device add user@machine --install

# Same-host unprivileged user (root never writes into the user's home):
sudo ocliv device add --local-user alice
```

If SSH is unavailable, fall back to interactive pairing:

```sh
# On the publisher machine:
ocliv pair https://relay.example.net

# On the relay host:
ocliv relay approve <CODE> --tenant default
```

### 4. Host a local MCP server or web app

```sh
# Persistent MCP server with ChatGPT trusted (managed OAuth):
ocliv host mcp 8765 --name tools --trust chatgpt

# Persistent stdio MCP server bridged to Streamable HTTP:
ocliv host --stdio --name tools --trust chatgpt -- ./my-mcp-server

# Persistent protected web app:
ocliv host http 3000 --name app

# Ephemeral protected web tunnel (wildcard edge):
ocliv 3000
```

---

## Everyday CLI

```sh
# Lifecycle & control panel
ocliv status                                       # Relay, device, services, trusted clients, and pending OAuth clients
ocliv stop tools                                   # Immediately disable public access, retain route identity
ocliv start tools                                  # Start a stopped hosted service
ocliv restart tools                                # Non-destructive restart/rebind
ocliv remove tools                                 # Permanently retire service & revoke route (interactive [y/N] or --yes)
ocliv doctor                                       # Diagnose key, relay, local service, and DNS/TLS
ocliv update [--check] [--yes]                     # Check for or install signed client updates from your relay

# Route-scoped OAuth trust & revocation
ocliv trust tools chatgpt                          # Trust ChatGPT's exact HTTPS callback on `tools`
ocliv trust tools --redirect-uri https://...       # Pin an exact HTTPS callback URI on `tools`
ocliv trust tools --client <CLIENT_ID>             # Approve a specific pending client directly
ocliv trust tools --list                           # List active trust policies on `tools`
ocliv untrust tools chatgpt                        # Revoke a trust policy
ocliv revoke client <CLIENT_ID> --service tools    # Revoke an OAuth client's access

# Device management (on relay host)
ocliv device list                                  # List enrolled devices/keys
ocliv device revoke <KEY_ID>                       # Revoke a publisher device key
```

Low-level administrative plumbing (`ocliv relay ...`, `ocliv authz ...`, `ocliv service ...`, `ocliv profile ...`) remains available for advanced automation; see [docs/OPERATOR.md](docs/OPERATOR.md).

---

## MCP & OAuth

Every managed MCP route (`ocliv-managed`) runs a route-scoped OAuth 2.1 Authorization Server at the relay:

- **Default-deny registration:** Unknown Dynamic Client Registrations land in `pending` state and cannot mint tokens until approved.
- **Route-scoped exact-redirect trust policies:** Running `ocliv host mcp 8765 --name tools --trust chatgpt` (or `ocliv trust tools chatgpt`) persists a durable trust policy scoped strictly to that `(tenant, route)` pinning ChatGPT's exact HTTPS callback (`https://chatgpt.com/connector_platform_oauth_redirect`). Any extra, wrong, non-HTTPS, cross-route, or cross-tenant redirect URI fails closed to pending approval.
- **Full PKCE and audit trail.** Auto-approved registrations enforce PKCE S256, route-bound RFC 8707 resource indicators, and RFC 9207 `iss` parameters. They emit a distinct `authz-auto-approve` audit event. Revoking a trust policy stops new approvals under that policy and invalidates grants derived from it.

For private MCP access, `ocliv connect tools` creates a single-use enrollment URL for one client connection. Treat that URL as sensitive. Use `ocliv connect list tools` to inspect connections, `ocliv connect reauthorize tools CONNECTION_ID` to replace an authorization, and `ocliv connect revoke tools CONNECTION_ID` to retire it. Each client can use its own enrollment on the same publication.

See [docs/MCP-HOSTING.md](docs/MCP-HOSTING.md) for stdio bridging, upstream OAuth, and client integration details.

---

## Agent API Keys

Private connections use interactive OAuth. For autonomous agents that cannot run a browser, issue an **Agent API key**:

```sh
ocliv connect agent create tools --label my-agent    # one-time key display
ocliv connect agent list tools
ocliv connect agent status tools ak_...
ocliv connect agent rotate tools ak_...              # previous key dies immediately
ocliv connect agent revoke tools ak_...              # access denied at once
```

| Connection type | Auth | Endpoint |
| --- | --- | --- |
| Private connection URL | Interactive OAuth | Single-use enrollment URL |
| Agent API key | Noninteractive `Authorization: Bearer ocliv_ak_...` | Canonical MCP endpoint (`.../r/<route>/mcp`) |

An agent key is **not** a provider inference key, **not** a publisher enrollment key, and **not** an Ocliv admin credential — it only authenticates one agent to one service route with tool-call scopes, and the raw key is displayed exactly once.

---

## Security Model

- **Default-deny exposure:** Tunnels are private by default; `--public` requires explicit tenant policy opt-in.
- **Fail-closed authority & crypto boundaries:** Private keys and env files are loaded via single-FD `O_NOFOLLOW` with regular-file, `0600`, and owner checks. Body-bearing management mutations require negotiated `mgmt_body_sig_v2`.
- **Forward-only state & rollback-guarded restore:** Schema migrations are strictly forward-only. Offline backups (`VACUUM INTO`) verify checksums and refuse restores that would resurrect revoked keys, leases, publications, OAuth grants, or trust policies unless `--reset-authority` is explicitly passed.
- **Signed release trust root:** Release manifests are verified against an embedded Ed25519 trust root with SHA-256 artifact digests and anti-rollback sequence numbers.

Authority invalidation denies fresh requests and interrupts affected active exchanges, including quiet streaming responses and managed WebSockets. Independently authorized exchanges remain active. Bytes already admitted to the transport may still be in flight when invalidation commits.

See [docs/SECURITY.md](docs/SECURITY.md) for the complete threat model and invariants.

---

## Deployment

Two production edge modes are supported:

- **`wildcard` (default):** Wildcard DNS (`*.t.<domain>`) + single DNS-01 wildcard certificate. Supports both HTTP/WS subdomain tunnels and MCP path routes.
- **`single-host`:** Single public hostname with standard ACME TLS (no wildcard DNS required). Serves agent control and path-based MCP routes (`/r/<route-id>/mcp`).

See [docs/SETUP.md](docs/SETUP.md), [docs/HOME-HOST.md](docs/HOME-HOST.md), [docs/VPS.md](docs/VPS.md), and [docs/OPERATOR.md](docs/OPERATOR.md) for complete deployment guides.

---

## Project Status

**Active development.** The signed release 1017 candidate uses schema V29. Its isolated tests covered mixed publishers at sequences 1015, 1016 and 1017, managed OAuth and agent access, WebSocket invalidation, and Control Center recovery. Verify the signed bundle and follow the forward-only migration procedure before considering a deployment. Official ChatGPT and Gemini interoperability and independent off-LAN acceptance are separate checks.

---

## Development

Requires Go 1.26+ (single Go module, `CGO_ENABLED=0`).

```sh
# Build binary:
go build -trimpath -o dist/ocliv ./cmd/ocliv

# Repository hygiene, formatting, vet, and test suites:
./scripts/check-repo-hygiene.sh
go vet ./...
go test ./... -count=1 -timeout=420s
```

### Documentation & Skills

| Resource | Purpose |
|---|---|
| [docs/FOR_BEGINNERS.md](docs/FOR_BEGINNERS.md) | Plain-English beginner's manual (AI/MCP safety warnings, step-by-step setup, ChatGPT & Gemini) |
| [docs/CONNECTING-CHATGPT-AND-GEMINI.md](docs/CONNECTING-CHATGPT-AND-GEMINI.md) | Step-by-step guide for registering Ocliv MCP servers with ChatGPT and Gemini |
| [docs/SETUP.md](docs/SETUP.md) | Relay installation, edge modes, and TLS setup |
| [docs/OPERATOR.md](docs/OPERATOR.md) | Day-2 operations, backups, restores, and key lifecycle |
| [docs/MCP-HOSTING.md](docs/MCP-HOSTING.md) | Publishing local HTTP and stdio MCP servers |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, authority boundaries, and crypto invariants |
| [docs/PROTOCOL.md](docs/PROTOCOL.md) | Wire protocol and capability negotiation |
| [docs/qualification/CURRENT.md](docs/qualification/CURRENT.md) | Current verification ledger by exact commit SHA |
| [skills/ocliv-setup-and-ops/SKILL.md](skills/ocliv-setup-and-ops/SKILL.md) | Portable AI agent skill for setting up and troubleshooting Ocliv |

### Repository Layout

- `cmd/ocliv/` — Unified CLI and relay entrypoint
- `internal/` — Core Go packages (`access`, `agent`, `authz`, `cli`, `config`, `control`, `doctor`, `identity`, `installer`, `lease`, `limits`, `mcp`, `protocol`, `proxy`, `relay`, `setup`, `store`, `transport`)
- `packaging/` — Systemd units, Caddyfiles, and signed client bootstrap installer
- `scripts/` — Repository hygiene, reproducible release builder, and qualification harnesses
- `skills/` — Portable AI agent operator skills
- `tests/` — Integration suites and fixtures
- `docs/` — Operator, setup, security, protocol, and qualification documentation

---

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
