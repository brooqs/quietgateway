# QuietGateway

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![SAST: Remedify](https://img.shields.io/badge/SAST-Remedify-2ea44f)](https://remedify.io)

A single-binary, self-hosted **gateway platform** written in Go: reverse proxy, automatic TLS, Headscale/Tailscale mesh, WireGuard VPN, nftables firewall, PPPoE WAN uplink, edge-node fleet management with one-step VPS provisioning, and a live operations dashboard — all behind an embedded bilingual UI and SQLite.

QuietGateway started as a clean-room reverse-proxy panel and has grown into the control plane for a private network. Proxy hosts are only the entry point: route traffic to local services or push it to VPS edge nodes, enroll nodes in a Headscale tailnet, manage ACL policy, watch hub and node resources over managed SSH, and keep the firewall and uplink in the same place. Nginx remains an external dependency; QuietGateway generates, validates, applies and reloads its configuration deterministically.

> QuietGateway is an independent project. It is not endorsed or supported by Nginx, Inc. or any proxy-manager project. An optional importer for legacy Nginx Proxy Manager databases is included for migration only; QuietGateway itself is a standalone gateway platform.

> **Renamed from npm-go.** Earlier releases shipped as `npm-go` with the
> `NPM_GO_*` environment prefix, the `/var/lib/npm-go` data directory, the
> `/etc/npm-go/npm-go.env` environment file, and the `npm-go.service`
> systemd unit. To migrate: stop the old service, `sudo mv /var/lib/npm-go
> /var/lib/quietgateway`, copy environment values to
> `/etc/quietgateway/quietgateway.env` with the new `QUIETGATEWAY_*` names,
> `sudo systemctl disable --now npm-go`, then install the `quietgateway`
> package and enable `quietgateway.service`.

## Current scope

### Operations dashboard

- Background collector publishes a warm dashboard snapshot every 15 seconds, so the Overview page opens instantly from cache; the manual refresh button triggers an on-demand collection
- Overview landing page with hub CPU, memory, disk, uptime, OS and load metrics
- Live edge-node telemetry collected over managed SSH (CPU, memory, disk, nginx/agent services, Tailscale IP, Docker containers)
- Service health cards for Nginx, WAN, firewall, WireGuard, Tailscale and Headscale
- Certificate expiry timeline and prioritized attention alerts (expired certificates, WAN down, pending firewall confirmation, offline nodes)
- Retrospective resource history sampled every minute and retained for 7 days, charted per hub or edge node over 1h / 6h / 24h / 7d with automatic downsampling
- Automatic refresh every 30 seconds and click-through navigation to each module

### Reverse proxy and TLS

- Web panel embedded directly into a single Go binary with `go:embed`
- Administrator authentication, hashed cookie-based sessions, mandatory password rotation, and credential-versioned session rotation
- Atomic per-client and per-account login rate limiting with trusted-proxy support
- Proxy hosts stored in SQLite; route to local services or a selected edge node
- Custom upstream headers and allowlisted advanced Nginx directives
- Deterministic Nginx generation, staging preflight via `nginx -T`, exact include verification, atomic apply and rollback
- SNI and certificate verification for HTTPS upstreams
- Let's Encrypt certificates via Cloudflare DNS-01 (wildcards included), automatic renewal, custom PEM/combined-PEM uploads, and HTTP-to-HTTPS redirects
- Access Lists with ordered IP allow/deny rules and HTTP Basic Authentication

### Edge nodes and VPS provisioning

- Hub-wide fixed Ed25519 management SSH key generated once, shown as public key + install command, with rotation
- One-step provisioning: preflight SSH, create a Headscale preauthorization key, register the node, install nginx and Tailscale, join the tailnet, upload the node agent and token, install systemd, and verify connectivity
- Token-protected edge node agent (`quietgateway node`) listening only on the tailnet/private address
- Hub pushes desired proxy hosts, certificates and access lists to each edge node on change
- Edge node records store SSH management metadata so the dashboard can collect live metrics

### Mesh and policy

- Headscale module: connection config, users CRUD, nodes (rename/delete/routes), preauth key registration, and live node overview
- HuJSON-preserving ACL policy editor with groups, tags, rules and subnet-route helper
- Tailscale mesh setup wizard (lab-gateway subnet advertisement or VPS hub) with automatic route approval
- Edge-node provisioning automatically maintains `group:edge` and the required API, DNS and lab-subnet ACL rules

### Network and host control

- Optional WireGuard VPN server management (Linux): managed kernel interface, peers with one-time client configs and QR, live handshake and transfer counters; disabled WireGuard no longer opens a firewall port
- nftables firewall with local/private/public modes, three-stage UDP port knocking, timed rollback safety window, trusted-network/interface allowances and NAT masquerade; Tailscale/Headscale access works through the trusted `tailscale0` interface without requiring WireGuard
- First-run setup wizard: profile-based deployment presets (CGNAT lab, VPS, LAN, existing tailnet, manual), read-only host preflight, preview-before-apply plan, Headscale connection, lab-subnet advertisement/approval, firewall allowances/mode with admin-lockout guards, and reopen from Settings
- PPPoE WAN management (Linux): interface discovery, peer-file generation, managed `chap-secrets` block, connect/disconnect, boot persistence and live uplink state
- Web Settings panel for ACME/Cloudflare configuration, system information and the edge SSH key

### Delivery

- Debian packages for amd64 and arm64 with systemd units for hub (`quietgateway.service`) and node agent (`quietgateway-node.service`)
- Vanilla HTML, CSS and JavaScript frontend with no runtime Node.js dependency; Turkish and English embedded locales
- Light/dark theme with Auto (follows the system preference), Light and Dark options, persisted in `localStorage` and applied before styles load to avoid flashing
- Pure-Go SQLite (`modernc.org/sqlite`), static `CGO_ENABLED=0` builds

Documentation:

- [Documentation index](docs/README.md)
- [Installation and configuration](docs/INSTALL.md)
- [User guide](docs/USER-GUIDE.md)
- [Operations and troubleshooting](docs/OPERATIONS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [Recipes and fleet maintenance design](docs/RECIPES.md)
- [First-run setup wizard](docs/SETUP-WIZARD.md)
- [VPN-first private gateway design](docs/DESIGN-VPN-FIRST.md)

## Requirements

- Go 1.26 or newer
- Nginx for local Nginx management mode
- The API and UI can run without Nginx for development

## Quick start

```bash
go run ./cmd/quietgateway --data-dir ./data --manage-nginx=false
```

Open `http://127.0.0.1:8090`. The initial administrator password is printed to the terminal on the first run. The administrator must replace this temporary password before any management API is available.

To provide an explicit initial administrator password:

```bash
QUIETGATEWAY_ADMIN_EMAIL=admin@example.com \
QUIETGATEWAY_ADMIN_PASSWORD='a-strong-temporary-password' \
go run ./cmd/quietgateway --data-dir ./data --manage-nginx=false
```

The initial password is still marked for mandatory rotation, even when it is supplied explicitly.

## Build

```bash
make build
./dist/quietgateway serve --data-dir ./data
```

Static Linux binary example:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags='-s -w' \
  -o dist/quietgateway-linux-amd64 ./cmd/quietgateway
```

The `serve` command is optional; `quietgateway --data-dir ./data` is equivalent.

### Debian packages and releases

Releases are automated with GoReleaser. Pushing a tag matching `v*` runs the tests and builds and publishes Debian packages:

- `quietgateway_<version>_amd64.deb`
- `quietgateway_<version>_arm64.deb`
- `checksums.txt`

The project is developed on a private Gitea instance and mirrored to GitHub. On GitHub, the mirrored tag triggers `.github/workflows/release.yml`, which publishes the release artifacts at `https://github.com/brooqs/quietgateway/releases`; no repository secret is required there because public repositories get an automatic workflow token. Both pipelines use GoReleaser v2: `.goreleaser.yml` targets the internal Gitea instance and `.goreleaser-github.yml` targets GitHub.

Snapshots can be built locally with GoReleaser v2:

```bash
goreleaser release --snapshot --clean
```

Install a downloaded package on Debian/Ubuntu with:

```bash
sudo apt install ./quietgateway_<version>_amd64.deb
```

The package installs `/usr/bin/quietgateway`, documentation under `/usr/share/doc/quietgateway/`, the `quietgateway.service` systemd unit, and `/etc/quietgateway/quietgateway.env.example`. It does not modify Nginx configuration or start the service automatically.

### systemd service

After installing the Debian package, prepare the environment file and start the service:

```bash
sudo cp /etc/quietgateway/quietgateway.env.example /etc/quietgateway/quietgateway.env
sudo chmod 600 /etc/quietgateway/quietgateway.env
sudo editor /etc/quietgateway/quietgateway.env
sudo systemctl enable --now quietgateway
sudo systemctl status quietgateway
```

The packaged unit runs `/usr/bin/quietgateway serve --data-dir /var/lib/quietgateway` and reads optional settings from `/etc/quietgateway/quietgateway.env`. Set `QUIETGATEWAY_LISTEN=0.0.0.0:8090` in that file if the panel must be reachable from the LAN; the default remains loopback-only. The service runs as root because it must write Nginx include files and reload the local Nginx service. If you previously ran quietgateway manually using `/root/.config/quietgateway`, stop the manual process and copy that data directory to `/var/lib/quietgateway` before enabling the service.

Common service commands:

```bash
sudo systemctl start quietgateway
sudo systemctl stop quietgateway
sudo systemctl restart quietgateway
sudo journalctl -u quietgateway -f
```

## Optional migration from Nginx Proxy Manager

These tools exist only to move existing proxy hosts into QuietGateway; they are not required to use the platform.

### Web UI import with host selection

Administrators can import directly from the panel:

1. Open **Proxy Hosts → Import from NPM**.
2. Upload the Nginx Proxy Manager `database.sqlite` file and click **Read Database**.
3. The preview lists every active NPM proxy host with its domains, forward target, SSL state, and any compatibility warnings. Hosts that conflict with existing quietgateway domains or have invalid fields are disabled with a reason.
4. Uncheck any hosts you do not want to import, then click **Import Selected**.

Previewing only reads the uploaded database and does not modify quietgateway. The file is re-uploaded during the final step (maximum 64 MiB), and only selected hosts are persisted. Imported certificates and the updated Nginx configuration are applied automatically. NPM Let's Encrypt certificate files still require the CLI `--letsencrypt-dir` option described below; the web flow imports custom PEM certificates from the database and creates renewal placeholders for the others.

### CLI import

The `import-npm` command reads an Nginx Proxy Manager SQLite database in read-only mode and imports active proxy hosts and certificates into an existing or new quietgateway data directory. Stop the quietgateway service before importing and back up the target data directory first.

```bash
sudo systemctl stop quietgateway
sudo quietgateway import-npm \
  --source ./database.sqlite \
  --data-dir /var/lib/quietgateway \
  --email admin@example.com \
  --dry-run
```

Review the report, then run without `--dry-run`:

```bash
sudo quietgateway import-npm \
  --source ./database.sqlite \
  --data-dir /var/lib/quietgateway \
  --email admin@example.com
sudo systemctl start quietgateway
```

What is imported:

- Active proxy hosts (`is_deleted = 0`), their domains, forward scheme/host/port, enabled state, WebSocket setting, and allowlisted `advanced_config` directives.
- Custom certificates whose PEM certificate and private key are stored in NPM's `certificate.meta` field. Certificate domains are taken from the certificate SAN when available.
- Let's Encrypt certificate metadata as renewal placeholders when certificate files are not supplied.
- When NPM's Let's Encrypt files are available (for example from a Docker volume), pass `--letsencrypt-dir` pointing to `/etc/letsencrypt` or `/etc/letsencrypt/live`. quietgateway looks for `npm-<source-id>/fullchain.pem` and `privkey.pem` and imports issued certificates so hosts can keep their TLS assignment.

```bash
docker cp <npm-container>:/etc/letsencrypt ./npm-letsencrypt
sudo quietgateway import-npm \
  --source ./database.sqlite \
  --data-dir /var/lib/quietgateway \
  --letsencrypt-dir ./npm-letsencrypt \
  --email admin@example.com
```

Behavior and limitations:

- Deleted NPM records are skipped. Re-running the import skips certificates and domains that already exist in quietgateway.
- NPM users, password hashes, and sessions are not imported. Manage the quietgateway administrator with the normal bootstrap and `reset-password` flows.
- Access lists, custom locations, proxy caching, exploit blocking, HSTS, the HTTP/2 toggle, and forwarded-proto trust are not represented yet; the importer imports the base host and prints warnings for those features.
- Unsupported `advanced_config` directives are skipped with a warning instead of bypassing quietgateway's directive allowlist.
- Hosts referencing a certificate that is not yet issued are imported without SSL and with a warning. Renew the placeholder certificate in the **Certificates** screen (with `QUIETGATEWAY_CLOUDFLARE_API_TOKEN` configured), then assign it to those hosts.
- NPM DNS provider credentials are never imported or copied into quietgateway; configure `QUIETGATEWAY_CLOUDFLARE_API_TOKEN` in the service environment instead.

## Password recovery

An administrator can reset a password from the command line. The password is read from `QUIETGATEWAY_ADMIN_PASSWORD` so it is not exposed in command-line arguments. If the environment variable is empty, a temporary password is generated and printed once.

```bash
QUIETGATEWAY_ADMIN_PASSWORD='a-new-temporary-password' \
  ./dist/quietgateway reset-password \
  --data-dir ./data \
  --email admin@example.com
```

The reset increments the account credential version, revokes every active session, and requires the temporary password to be changed after the next login. Reset only reads the data-directory and administrator-email settings, so unrelated server configuration cannot block recovery.

## Configuration

| Environment variable | Default | Description |
|---|---:|---|
| `QUIETGATEWAY_LISTEN` | `127.0.0.1:8090` | API and UI listen address |
| `QUIETGATEWAY_DATA_DIR` | user config directory | SQLite and runtime data directory |
| `QUIETGATEWAY_ADMIN_EMAIL` | `admin@example.com` | Initial administrator email |
| `QUIETGATEWAY_ADMIN_PASSWORD` | generated | Initial or reset administrator password |
| `QUIETGATEWAY_NGINX_BINARY` | `nginx` | Nginx executable path |
| `QUIETGATEWAY_NGINX_CONFIG` | `/etc/nginx/nginx.conf` (`C:\nginx\conf\nginx.conf` on Windows) | Main Nginx configuration file |
| `QUIETGATEWAY_NGINX_INCLUDE_DIR` | `/etc/nginx/conf.d` (`C:\nginx\conf\conf.d` on Windows) | Directory for generated configuration |
| `QUIETGATEWAY_NGINX_CA_BUNDLE` | `/etc/ssl/certs/ca-certificates.crt` on Linux, `/etc/ssl/cert.pem` on macOS, empty on Windows | PEM CA bundle used to verify HTTPS upstreams |
| `QUIETGATEWAY_NGINX_VERIFY_UPSTREAM_TLS` | `true` | Verifies HTTPS upstream certificates; SNI is always enabled |
| `QUIETGATEWAY_MANAGE_NGINX` | `true` | Enables Nginx configuration generation and reload |
| `QUIETGATEWAY_SESSION_TTL` | `24h` | Session lifetime |
| `QUIETGATEWAY_SECURE_COOKIE` | `false` | Set to `true` when the service is only available over HTTPS |
| `QUIETGATEWAY_TRUSTED_PROXIES` | empty | Comma-separated proxy IP addresses or CIDRs allowed to supply `X-Forwarded-For` |
| `QUIETGATEWAY_CLOUDFLARE_API_TOKEN` | empty | Default Cloudflare API token with Zone:Read and DNS:Edit permissions for ACME DNS-01; a token saved from Settings overrides it |
| `QUIETGATEWAY_ACME_STAGING` | `false` | Initial Let's Encrypt staging selection; can be changed from Settings |
| `QUIETGATEWAY_ACME_DNS_RESOLVERS` | `1.1.1.1:53,8.8.8.8:53` | Initial recursive resolvers used for ACME DNS-01 checks; can be changed from Settings |

Most settings are also available as command-line flags. Run the binary with `--help` to list them. Malformed environment values stop startup instead of silently selecting a fallback. An explicitly configured CA bundle must point to an accessible regular file.

Nginx does not automatically use the operating-system trust store for upstream verification. When upstream TLS verification is enabled, quietgateway therefore requires a non-empty PEM CA bundle and stops startup if none is configured. Windows has no implicit bundle path, so configure `QUIETGATEWAY_NGINX_CA_BUNDLE` (or `--nginx-ca-bundle`) with a PEM file, or explicitly set `QUIETGATEWAY_NGINX_VERIFY_UPSTREAM_TLS=false` / `--nginx-verify-upstream-tls=false` when verification cannot be provided.

When quietgateway runs behind a reverse proxy, configure `QUIETGATEWAY_TRUSTED_PROXIES` with the proxy addresses. Forwarded client addresses are accepted only from a trusted immediate peer and are parsed from right to left. Untrusted peers cannot spoof the login rate-limit key by setting `X-Forwarded-For`.

> The default listener changed from `:8090` to `127.0.0.1:8090`. Set `QUIETGATEWAY_LISTEN=0.0.0.0:8090` explicitly for deployments that intentionally require direct network access.

## Architecture overview

```text
Browser → Go API → SQLite
             └────→ Nginx config renderer → nginx -T → include check → reload
```

Web assets are embedded with `go:embed`. Running the application does not require Node.js, npm, or a separate web server.

All proxy host mutations are serialized. Before a candidate is committed, quietgateway renders it into an isolated staging directory with a temporary copy of the main configuration and validates it there. The database write, complete host snapshot, atomic Nginx file write, final validation, and reload then occur under the same mutation lock so concurrent requests cannot publish stale configuration or expose a failed candidate on the live include path.

## Nginx integration

The application writes the generated configuration to:

```text
$QUIETGATEWAY_NGINX_INCLUDE_DIR/quietgateway.conf
```

The main Nginx configuration must include the managed directory. A typical Debian/Ubuntu configuration already contains:

```nginx
http {
    include /etc/nginx/conf.d/*.conf;
}
```

Before every reload, quietgateway runs:

```bash
nginx -T -c /etc/nginx/nginx.conf
```

The expanded configuration must contain an exact configuration-file marker for the generated path after path canonicalization. Configuration warnings that indicate conflicting server names or listen options are treated as failures. Standard output and diagnostics are captured separately, and only bounded stderr diagnostics are returned. If candidate preflight validation fails, the live generated file is never replaced. If a publish test or reload fails, the previously generated configuration is restored and the running Nginx configuration is left untouched.

Nginx commands use a fixed executable and separate arguments. They never invoke a shell. Commands have bounded execution time, and on Unix the entire command process group is terminated on timeout so descendant processes cannot keep output pipes open indefinitely.

## TLS certificates with Cloudflare DNS-01

Certificate issuance uses Let's Encrypt ACME DNS-01 through Cloudflare. Configure a Cloudflare API token with **Zone:Read** and **DNS:Edit** permissions for the managed zones, then set it in the service environment:

```bash
QUIETGATEWAY_CLOUDFLARE_API_TOKEN='your-cloudflare-api-token'
```

The token is read from the environment or a protected secret file, and is never stored in SQLite. Use `--acme-staging` or `QUIETGATEWAY_ACME_STAGING=true` while testing against the Let's Encrypt staging directory. DNS-01 zone discovery and propagation checks use public resolvers (`1.1.1.1:53,8.8.8.8:53`) by default so a local DNS forwarder that drops SOA/NS records cannot cause the zone to be misdetected; override this with `QUIETGATEWAY_ACME_DNS_RESOLVERS` or `--acme-dns-resolvers` if required. The panel's **Certificates** section creates and renews certificates; certificate and private key files are stored under `<data-dir>/certificates/<id>/` with restrictive permissions.

### Settings panel

The **Settings** section manages ACME and Cloudflare settings without restarting the service:

- Default ACME contact email (prefilled when issuing certificates)
- Let's Encrypt staging toggle
- ACME DNS resolvers (persisted in SQLite)
- Cloudflare API token, write-only in the API; when saved from the panel it is stored in `<data-dir>/secrets/cloudflare-api-token` with `0600` permissions and overrides `QUIETGATEWAY_CLOUDFLARE_API_TOKEN`. Removing the stored token falls back to the environment variable.
- Read-only system information: version, data directory, Nginx management state, Nginx config paths, and upstream TLS verification setting.

Changes take effect immediately for subsequent certificate issuance/renewal; provider settings are updated atomically under the certificate lock. The token value is never returned by the API.

Wildcard certificates require both the wildcard and the apex domain when the apex must also be served:

```text
*.example.com
example.com
```

A wildcard certificate covers exactly one leftmost label: `*.example.com` covers `app.example.com`, but not `example.com` or `a.b.example.com`. Assign a certificate to a proxy host from the host dialog. When **Redirect HTTP to HTTPS** is enabled, Nginx listens on ports 80 and 443 and redirects HTTP requests to HTTPS; otherwise it proxies both schemes. Nginx management must be enabled for TLS hosts. Certificates expiring within 30 days are renewed automatically by a background scheduler every 12 hours, and Nginx is reloaded after a successful renewal.

## Dashboard

After login, QuietGateway opens on **Overview**. The dashboard is served by `GET /api/dashboard` and combines:

- Hub host metrics (`/proc`, filesystem, uptime, OS/kernel) using `internal/hostinfo`
- Per-edge-node metrics collected concurrently over SSH with the managed Ed25519 key; unreachable nodes fail independently so the rest of the dashboard stays responsive
- Proxy host, certificate, access list, edge node, Headscale, WireGuard, WAN and firewall summaries
- Prioritized alerts for expired/expiring certificates, node errors/offline state, WAN outages, pending firewall confirmation, Nginx readiness and Headscale/Tailscale connectivity

The edge node agent API remains the source of desired-state synchronization; SSH is only used for management and telemetry, and credentials are never stored or returned.

The collector runs in a background goroutine started with the server: `GET /api/dashboard` returns the cached snapshot immediately, `POST /api/dashboard/refresh` collects a fresh snapshot synchronously, and `GET /api/dashboard/history?target=hub|nodeId&hours=24` returns downsampled resource history for the hub or a selected edge node.

## Edge nodes and one-step provisioning

Open **Proxy Hosts → Edge Nodes** to manage the fleet. A provisioning request (`POST /api/edge-nodes/provision`):

1. Runs a read-only SSH preflight (architecture match, nginx/tailscale presence, host key fingerprint) — no node record or preauth key is created if this fails.
2. Adds the selected Headscale user to `group:edge` and ensures accept rules for the hub API, tailnet DNS resolvers and advertised lab routes.
3. Mints a Headscale preauth key for the selected user, installs nginx and Tailscale on the VPS, joins the login server with `--accept-routes`, and discovers the tailnet IPv4 address.
4. Uploads the hub binary, writes the node token (`0600`) and `/etc/quietgateway/node.env`, installs `quietgateway-node.service`, starts the agent, and verifies `/api/node/status`.

Once deployed, the node stores its SSH host, port, user and host-key fingerprint for the dashboard. Add or edit a proxy host and select the edge node as its target; QuietGateway pushes the desired hosts, certificates and access lists automatically and reloads Nginx on the node.

## Headscale mesh

The **Headscale** tab manages a Headscale control plane (v0.29.x REST API) reachable from the hub, normally over the tailnet:

- Connection settings with write-only API key stored in `<data-dir>/secrets/headscale-api-key` (`0600`)
- Users, nodes, routes, preauth keys and node registration
- HuJSON-preserving policy editing for groups, tags, rules and subnet ACLs
- Local Tailscale status and the mesh setup wizard (advertise lab subnet and auto-approve routes)

The hub and edge nodes use Headscale/Tailscale for mesh connectivity while QuietGateway keeps proxy, firewall, DNS and ACL configuration in one place.

## Firewall and remote access

With Headscale/Tailscale in place, the tailnet is the primary private access path. Tailscale already runs WireGuard under the hood, so the standalone **WireGuard** module is now optional:

- **Headscale/Tailscale (recommended):** `tailscale0` is a trusted interface; tailnet traffic reaches the panel, SSH, proxy hosts and (when allowed) the LAN/NAT path without opening an inbound port on the WAN. Outbound NAT traversal/DERP connections are unrestricted by the input policy.
- **Standalone WireGuard (optional):** keep it for devices that cannot run Tailscale, guest/legacy clients, or as a control-plane-independent fallback. The firewall only opens the WireGuard UDP port when the WireGuard module is enabled; disabling WireGuard removes the UDP allow rule while preserved peers remain stored.
- **Firewall modes:** `local` keeps SSH/80/443 open for bootstrap; `public` intentionally exposes HTTP/HTTPS alongside optional WireGuard and SSH; `private` (`vpn` in the API/state) closes 80/443 on untrusted interfaces, restricts SSH to port knocking, and relies on trusted interfaces such as `tailscale0` and the LAN. Transitions to private mode still use the 5-minute confirmation/rollback window, and a private mode with WireGuard disabled is valid as long as `tailscale0` (or another trusted interface/network) provides access.

The raw ruleset keeps `policy drop`, accepts loopback and established/related traffic, accepts allowed interfaces and sources, optionally adds the WireGuard UDP rule, and applies NAT masquerade to the configured WAN interface for trusted sources.

## WireGuard VPN (Linux, optional)

The **WireGuard** tab manages a single kernel interface (default
`quietgateway0`) and its peers when standalone WireGuard access is needed:

- Server settings: listen port (validated against the kernel's ephemeral
  port range), tunnel subnet, MTU, optional DNS, endpoint host, and the
  networks peers are allowed to reach.
- Peers get an automatically allocated tunnel address and a one-time client
  configuration, shown with a QR code and downloadable as `.conf`. The
  client private key is generated at creation, displayed once, and never
  stored; rotating a peer issues a fresh key pair.
- Live last-handshake time and transfer counters are read from the kernel.
- The server private key lives under `<data-dir>/secrets/` with `0600`
  permissions and is never returned by the API.

WireGuard management is Linux-only; on other platforms the tab reports the
module as unavailable. The original VPN-first design remains available in the
[design document](docs/DESIGN-VPN-FIRST.md) for background.

## Access Lists

Access Lists protect proxy hosts with reusable IP rules, HTTP Basic Authentication users, or both. Manage them from the **Access Lists** section and assign one to a proxy host from the host dialog.

- **IP rules** support IPv4/IPv6 addresses, CIDR ranges, and `all`, with `allow` or `deny` order. Nginx evaluates rules in order and quietgateway appends an implicit `deny all;` at the end when IP rules exist.
- **Users** are HTTP Basic Authentication credentials. Passwords must be 8–128 characters and are stored as bcrypt hashes (htpasswd crypt format, `$2y$`) in the generated auth file under `<data-dir>/access-lists/<id>/htpasswd` with restrictive permissions. Legacy `{SHA}` hashes keep authenticating until the user's password is changed; nginx verifies bcrypt via libcrypt on Linux (glibc/musl).
- **Satisfy Any** allows a request when either the IP rule or Basic Authentication succeeds. When disabled, every configured check must pass.
- **Pass Auth** forwards the accepted `Authorization` header to the upstream service. It is off by default; quietgateway strips the header before proxying when Basic Authentication is enabled so credentials are not leaked to backends.
- The auth file and Nginx configuration are updated atomically, and access list changes reload Nginx. An access list still assigned to a proxy host cannot be deleted.
- Basic Authentication sends reusable credentials on every request; use it together with HTTPS on the proxy host.

## Custom proxy configuration

Each proxy host supports:

- Additional upstream headers with validated names and values
- Advanced location-level Nginx directives
- WebSocket forwarding
- HTTP and HTTPS upstream targets

Advanced directives are restricted to an allowlist. Context-changing directives such as `server`, `location`, `include`, `proxy_pass`, `rewrite`, `return`, and raw `proxy_set_header` are rejected. This prevents the custom configuration field from becoming an arbitrary Nginx configuration injection point.

Custom header names and values are validated, and framework-managed or hop-by-hop names such as `Host`, `Content-Length`, `Connection`, `Upgrade`, and `X-Forwarded-For` are reserved. Use the dedicated custom-header field for headers sent to the upstream service.

## Localization

The web UI loads locale files embedded from `internal/ui/assets/locales/<code>.json`. Turkish and English are bundled by default, and the language selector in the login screen and sidebar remembers the chosen language in `localStorage`. This documentation uses the English UI labels.

To add a new language, copy one existing locale file, rename it with the new language code (for example `de.json`), and translate the values:

```json
{
  "meta": {
    "code": "de",
    "name": "Deutsch",
    "dir": "ltr"
  },
  "messages": {
    "login.title": "Administrator-Anmeldung"
  }
}
```

No Go code changes are needed. The embedded server discovers every `locales/*.json` file automatically and exposes the available languages through `/locales/index.json`; `meta.dir` can be set to `rtl` for right-to-left languages. Missing keys fall back to Turkish, and malformed locale files are ignored instead of breaking the panel. Rebuild the binary (or Debian package) after adding the file because locale assets are embedded in the single executable.

## Security model

- Passwords are SHA-256 pre-hashed and then hashed with `bcrypt`; plaintext passwords are never stored. The pre-hash preserves the documented 12–128 character policy beyond bcrypt's 72-byte input limit, while legacy bcrypt hashes remain verifiable during rotation.
- Session tokens are stored as SHA-256 hashes; cookies are `HttpOnly` and `SameSite=Strict`.
- Initial and administratively reset passwords must be changed before management access is enabled.
- Password changes increment a credential version, revoke every old session, and issue a new session token in the same database transaction.
- Login attempts are atomically reserved per client address and per account, so concurrent requests cannot bypass the thresholds.
- Forwarded client addresses are used only when the immediate peer is in the configured trusted-proxy list.
- Unknown accounts still execute a bcrypt comparison to reduce timing differences.
- API responses use `Cache-Control: no-store`.
- State-changing requests validate the `Origin` header when present.
- CRUD fields use allowlists, size limits, transactional writes, and parameterized SQL.
- The default listener is loopback-only. Public deployments should use Nginx for TLS termination and set `QUIETGATEWAY_SECURE_COOKIE=true`.

## Development

```bash
make test
make fmt
make vet
```

The current test suite covers:

- SQLite migrations, users, credential-versioned sessions, password rotation, and proxy host lifecycle
- Proxy host, reserved custom header, and advanced configuration validation
- Nginx rendering, IPv6 targets, HTTPS upstream verification and CA-bundle requirements, TLS proxy hosts, exact include checks, isolated staging preflight, and failed-validation/reload rollback
- ACME certificate validation, wildcard coverage matching, certificate storage, Cloudflare issuance lifecycle, host assignment, renewal failure handling, and certificate API flows
- Authenticated API flows, mandatory password changes, session rotation, atomic rate limiting, trusted-proxy parsing, cross-origin rejection, and embedded UI delivery
- Edge node CRUD/sync, SSH deploy and one-step provisioning, Headscale client/policy mutations, WAL and migration coverage, and dashboard assembly per service

## Security

- The source code is statically analyzed with [Remedify](https://remedify.io), an on-premise SAST platform (taint analysis, CWE coverage, AI-assisted remediation). Scans run in the project's own infrastructure; the code never leaves it.
- Dependency-level vulnerabilities are checked with `govulncheck` in the release pipeline.
- Report suspected security vulnerabilities privately to <davuthan@yaman.tr> instead of opening a public issue. You will receive a response before the next release train.

## License

QuietGateway is licensed under the Apache License, Version 2.0. See the `LICENSE` file for the full text.

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this project except in compliance with the License. You may obtain a copy of the License at <http://www.apache.org/licenses/LICENSE-2.0>.

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.
