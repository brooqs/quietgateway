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
- Nginx Proxy Manager SQLite import for proxy hosts and certificates with CLI, web upload preview, and selective host import (completed)
- Configuration backup and restore
- Nginx log viewer
- System resource metrics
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
- Panel/Nginx listen address bound to the access mode (local/vpn/public)
- nftables-based firewall with bootstrap/secure modes, delayed rollback, and
  silent-drop policies
- In-kernel SSH port knocking via nftables dynamic sets
- VPS setup command with non-ephemeral random WireGuard port selection

## Quality gates

- Go unit and integration tests
- API contract tests
- Core UI flow tests with Playwright
- `go vet`, `staticcheck`, and `govulncheck`
- Frontend linting and formatting
