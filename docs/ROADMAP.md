# Product roadmap

## Phase 0 — Project foundation (completed)

- Go module and Makefile
- Embedded HTML, CSS, and JavaScript panel
- API and UI health endpoint
- Configuration layer
- Clean architecture and English documentation

## Phase 1 — Proxy host management (completed)

- SQLite schema and forward-only migrations
- Administrator user, login/logout, and hashed sessions
- Mandatory password rotation for initial and reset passwords
- Credential-versioned sessions and token rotation after password changes
- Atomic per-IP and per-account login rate limiting with trusted-proxy support
- Proxy host CRUD
- Domain, upstream, custom header, and advanced configuration validation
- Deterministic Nginx configuration rendering and atomic writes
- `nginx -T`, canonicalized expanded-configuration include verification, candidate preflight, and controlled reload
- SNI and certificate verification for HTTPS upstreams
- Proxy host list, create, edit, and delete interface
- Allowlisted, location-scoped advanced Nginx directives

## Phase 2 — TLS and Let's Encrypt (in progress)

- HTTP-01 challenge server blocks
- Direct ACME client based on `lego` (completed)
- Certificate creation and renewal (completed)
- Automatic renewal scheduler (completed)
- Domain validation status and error reporting (completed)
- Cloudflare DNS-01 provider with wildcard certificates (completed)
- Proxy host TLS assignment and Force SSL redirects (completed)
- Pluggable DNS provider interface (planned)

## Phase 3 — Proxy management features

- Access lists, IP allowlists, and basic authentication (host-level completed)
- Web Settings panel for ACME, Cloudflare, and runtime information (completed)
- Redirection hosts (301/302)
- 404 hosts
- Server-sent event support
- Basic auth and forward auth upstreams
- Host/path-based forwarding
- Richer custom configuration controls with contextual validation
- Upstream health checks

## Phase 4 — Operations

- Audit log
- Optional Nginx Proxy Manager SQLite import for proxy hosts and certificates with CLI, web upload preview, and selective host import (completed)
- Configuration backup and restore
- Nginx log viewer
- Hub and edge-node resource metrics dashboard with SSH telemetry (completed)
- Prometheus endpoint
- Optional Prometheus/PostgreSQL storage
- API tokens and role-based access control

## Phase 5 — Deployment options

- Docker Compose
- Nginx management inside a container
- systemd package
- Debian/RPM packaging
- Multi-platform releases with GoReleaser (Debian packages completed as the initial stage)
- systemd service unit included in the Debian package (completed)
- Platform-specific Nginx binaries distributed as packages

## Phase 6 — VPN-first private gateway (in progress)

See `DESIGN-VPN-FIRST.md` for the full design.

- Rename to QuietGateway: binary, systemd service, data/config paths, and
  environment prefix (completed)
- WireGuard server module (Linux): managed interface, peer CRUD, one-time
  client config/QR, handshake status, netlink/wgctrl runtime backend
  (completed)
- Panel/Nginx listen address bound to the access mode (local/vpn/public) (completed)
- nftables-based firewall with bootstrap/secure modes, delayed rollback, and silent-drop policies (completed)
- In-kernel SSH port knocking via nftables dynamic sets (completed)
- WAN PPPoE management with boot persistence (completed)
- Headscale/Tailscale mesh integration, ACL policy editor and subnet routing (completed)
- Edge node agent, fleet sync and one-step VPS provisioning with automatic Headscale enrollment (completed)
- Operations dashboard with hub and edge-node live metrics over managed SSH (completed)
- API tokens and role-based access control (planned)

## Phase 7 — Proxmox and container workloads (planned)

Focused on operating VMs and self-hosted apps from the same gateway panel, without turning QuietGateway into a full virtualization or container orchestration platform.

### Proxmox VE monitoring

- Proxmox API client with strict TLS verification and an API token stored under `<data-dir>/secrets/` with `0600` permissions; tokens are never returned by the API
- Read-only inventory for cluster nodes, QEMU VMs and LXC containers: state, CPU/RAM/disk, uptime and network addresses
- Proxmox cards on the operations dashboard and alerts for offline nodes/VMs or sustained resource pressure
- Optional 7-day resource samples integrated into the existing history charts
- One-click “create proxy host” from a VM/LXC address, reusing the existing validation and certificate assignment flow
- Later, opt-in lifecycle actions (start/stop/reboot) guarded by explicit confirmation

### Docker app provisioner (Portainer-lite)

- Start with read-only container inventory on the hub and edge nodes: status, health, CPU/memory, logs, images, volumes and networks
- Compose stack management (create, edit, deploy, update, rollback) through the token-protected node agent; the Docker socket is never exposed over TCP
- Environment files and secrets stored atomically with `0600` permissions and redacted from API responses and logs
- Curated app template catalog (for example Jellyfin, Immich) with resource limits, health checks and one-click proxy-host wiring through Nginx
- Guardrails: explicit confirmation for destructive actions, no privileged mode by default, and audit entries for every deploy or change

## Phase 8 — Recipes and fleet maintenance (planned)

See [`RECIPES.md`](RECIPES.md) for the proposed manifest format and safety model.

- Track pending package updates, security updates and reboot-required state across hub and edge nodes
- Single-file versioned recipes (YAML front matter + `check` / `apply` / `verify` shell phases) with typed parameters
- Verified official recipes for updates, cleanup, backups, Tailscale/nginx/Docker maintenance and node bootstrap
- Community catalog on the website with search, version history, checksums, PR validation and import into the panel
- Execution through the node agent or managed SSH with per-node locks, timeouts, redacted logs, audit entries and dry-run mode
- Opt-in scheduled maintenance windows, node groups, approval flow and rollback hints for elevated/destructive recipes

## Phase 9 — First-run setup wizard (MVP completed; guided VPS automation planned)

See [`SETUP-WIZARD.md`](SETUP-WIZARD.md) for the design and delivery phases.

- Ask where QuietGateway will run (CGNAT lab, public VPS, LAN with port forwarding, existing tailnet, manual) and how the administrator will reach the panel (completed)
- Read-only host/network preflight: interfaces, WAN/CGNAT detection, Nginx/nftables/pppd/Tailscale availability and admin-path safety checks (completed)
- Profile-based presets for admin access/TLS settings, Headscale/Tailscale connection, firewall trusted interfaces/NAT and optional WireGuard guidance (completed)
- Preview-before-apply review with per-section results, resumable profile state, idempotent re-run and safe rollback/confirmation rules (completed)
- Wizard-admin lockout guards block unsafe private-mode combinations before any change; WAN/default-route interfaces can never be trusted (completed)
- Connect an existing Headscale and advertise/approve a lab subnet from the wizard (completed)
- Guided new-Headscale VPS onboarding: SSH preflight, install/configure Headscale and TLS, mint API key and verify a client join (planned W4)

## Quality gates

- Go unit and integration tests
- API contract tests
- Core UI flow tests with Playwright
- `go vet`, `staticcheck`, and `govulncheck`
- Frontend linting and formatting
