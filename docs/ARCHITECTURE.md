# QuietGateway architecture

## 1. Objective

`QuietGateway` (binary name `quietgateway`) is a self-hosted gateway platform implemented with Go, JavaScript, HTML, and CSS, and distributed as a single executable file. It combines a reverse proxy and TLS lifecycle manager with a Headscale/Tailscale mesh controller, edge-node fleet management and VPS provisioning, WireGuard VPN, nftables firewall, PPPoE WAN management, and a live operations dashboard.

Core goals:

- Embed the UI, API, business logic, and Nginx configuration renderer in one binary.
- Require no external Node.js, npm, or web server at runtime.
- Persist configuration, users, and sessions in an embedded database.
- Translate managed resources into validated Nginx configuration.
- Support straightforward cross-compilation for Linux, macOS, and Windows.

> Nginx Proxy Manager is an open-source project licensed under AGPL. This project is developed independently and does not copy its source code or copyrighted interface assets. If NPM code is reused, its AGPL obligations must be reviewed separately.

## 2. Meaning of “single binary”

The binary contains:

- HTTP API
- Web panel (HTML, CSS, and JavaScript)
- Go management logic
- SQLite database driver
- Nginx configuration templates

The Nginx runtime is managed through one of two models:

1. **Local Nginx mode:** The application manages a system Nginx installation using `nginx -T` and `nginx -s reload`. Nginx remains an operating-system dependency.
2. **Container mode (planned):** The application manages an Nginx container through the Docker API. Docker remains an operating-system dependency.

Embedding a platform-specific Nginx executable in the Go binary is technically possible, but the resulting artifact would no longer be portable. Nginx is therefore kept as a separate dependency in the MVP.

## 3. High-level flow

```text
Browser
   │  JSON / static assets
   ▼
Go HTTP API (127.0.0.1:8090)
   ├── Authentication and session management
   ├── ProxyHost CRUD
   ├── AccessList / Certificate services
   ├── Nginx configuration renderer
   └── SQLite repository
             │
             ▼
      quietgateway.conf
             │
             ▼
       nginx -T && include check && reload
```

Write operations follow this sequence:

1. Validate the request.
2. Render a candidate from the current snapshot plus the proposed record.
3. Stage the candidate in an isolated temporary include directory with a temporary copy of the main configuration whose managed include path is redirected to staging, then run `nginx -T` against that temporary main configuration.
4. Verify the exact include marker for the staged path, canonical paths, and blocking warnings.
5. Reject the request if preflight validation fails; the live generated file is never modified.
6. Commit the accepted change to SQLite.
7. Render the complete current snapshot, write it atomically, validate it again, and reload Nginx. If the test or reload fails, restore the previous generated file and preserve the previous published-state indicators.

The database change is durable even if the final Nginx reload fails. The API returns a warning indicating that the record was saved but Nginx could not be reloaded. A candidate that fails preflight validation is never persisted. Published status is reported under the same mutation lock as proxy-host changes and reloads.

## 4. Components

### 4.1 Go backend

- `cmd/quietgateway`: entry point, signal handling, and startup tasks.
- `internal/config`: environment, flag, and default configuration.
- `internal/model`: domain models.
- `internal/store`: persistence contract.
- `internal/store/sqlite`: pure-Go SQLite implementation.
- `internal/nginx`: validation, rendering, atomic writes, testing, and reload.
- `internal/certificate`: ACME DNS-01 issuance through Cloudflare, certificate domain validation, and atomic certificate file storage.
- `internal/accesslist`: IP rule and username validation, htpasswd hashing, and atomic auth file generation.
- `internal/settings`: persisted ACME/Cloudflare settings, secret token file storage, and defaults/override resolution.
- `internal/npmimport`: optional read-only Nginx Proxy Manager SQLite importer for proxy hosts, custom certificates, and Let's Encrypt files.
- `internal/password`: password policy, SHA-256 pre-hashing, bcrypt hashing, and verification.
- `internal/nodehub`: edge node registry, managed Ed25519 SSH key, SSH preflight/deploy/provisioning, desired-state sync and SSH metrics collection.
- `internal/node`: token-protected edge node agent API (`quietgateway node`) that materializes desired hosts, certificates and access lists and reloads node Nginx.
- `internal/headscale`: Headscale REST API client and HuJSON-preserving policy editor; `internal/mesh`: local Tailscale status and subnet-route advertisement.
- `internal/hostinfo`: cross-platform host metrics used by the dashboard.
- `internal/wireguard`, `internal/firewall`, `internal/wan`: Linux network and host control modules.
- `internal/server`: HTTP handlers (including `/api/dashboard`), sessions, rate limiting, and cross-origin protection.
- `internal/ui`: web application embedded with `go:embed`.

The HTTP layer uses the Go 1.22+ `net/http` routing patterns instead of an external web framework. This keeps the dependency surface and binary size small.

### 4.2 Web interface

The MVP uses build-free vanilla HTML, CSS, and JavaScript. Assets live under `internal/ui/assets` and are embedded into the binary with `go:embed`.

The frontend only calls same-origin `/api` endpoints. It does not use CDNs, external fonts, or remote assets.

UI translations live in `internal/ui/assets/locales/<code>.json`. Each language is a single JSON file with `meta` (`code`, `name`, `dir`) and a flat `messages` map. The embedded UI handler automatically builds `/locales/index.json` from all valid locale files, so adding a language requires only adding a new JSON file and rebuilding; missing keys fall back to another embedded locale and invalid files are skipped.

A React/Vite frontend can be introduced later without changing the Go backend. Only its compiled output would need to be embedded.

### 4.3 Storage

SQLite is stored at `<data-dir>/quietgateway.db`. The data directory defaults to the operating system's user configuration directory and can be overridden with `--data-dir` or `QUIETGATEWAY_DATA_DIR`.

Initial tables:

- `users`
- `sessions`
- `certificates`
- `access_lists`
- `access_list_clients`
- `access_list_users`
- `settings`
- `proxy_hosts`
- `proxy_host_domains`
- `proxy_host_headers`
- `wireguard_config`, `wireguard_peers`
- `firewall_state`, `wan_config`
- `edge_nodes` (including SSH management metadata)

The pure-Go `modernc.org/sqlite` driver is used, allowing static binaries to be built with `CGO_ENABLED=0`.

## 5. API design

### Authentication

- `POST /api/auth/login`
- `POST /api/auth/logout`
- `POST /api/auth/password`
- `GET /api/auth/me`

### Proxy hosts

- `GET /api/proxy-hosts`
- `POST /api/proxy-hosts`
- `GET /api/proxy-hosts/{id}`
- `PUT /api/proxy-hosts/{id}`
- `DELETE /api/proxy-hosts/{id}`

### Migration

- CLI: `quietgateway import-npm --source <database.sqlite> --data-dir <dir> [--dry-run] [--letsencrypt-dir <dir>]`
- API preview: `POST /api/import-npm/preview` (multipart `file`, dry-run read)
- API commit: `POST /api/import-npm/commit` (multipart `file` + JSON `hostIds` array)

The source Nginx Proxy Manager database is opened read-only from a temporary upload with a 64 MiB file limit. Deleted records are ignored, existing target domains/certificates are skipped, unsupported advanced directives or NPM features produce warnings, and DNS provider credentials are never imported. The web flow previews all active hosts as candidates and imports only the selected host IDs under the certificate and mutation locks, then reloads Nginx.

### Certificates

- `GET /api/certificates`
- `POST /api/certificates`
- `GET /api/certificates/{id}`
- `POST /api/certificates/{id}/renew`
- `DELETE /api/certificates/{id}`

### Settings

- `GET /api/settings`
- `PUT /api/settings`

Settings expose ACME defaults, Cloudflare token configuration status (never the token), and read-only system/Nginx paths. The Cloudflare token saved from the panel is kept in `<data-dir>/secrets/cloudflare-api-token` (`0600`), outside SQLite, and overrides the environment variable until removed.

### Access Lists

- `GET /api/access-lists`
- `POST /api/access-lists`
- `GET /api/access-lists/{id}`
- `PUT /api/access-lists/{id}`
- `DELETE /api/access-lists/{id}`

### Nginx

- `GET /api/nginx/status`
- `POST /api/nginx/reload`

Errors use a consistent envelope:

```json
{
  "error": {
    "code": "validation_error",
    "message": "The request could not be validated."
  }
}
```

## 6. Security

- Passwords are SHA-256 pre-hashed and then hashed with `bcrypt`; plaintext passwords are never stored.
- The 12–128 character password policy is enforced for initial, reset, and changed passwords. Legacy bcrypt-only hashes remain verifiable during mandatory rotation.
- Initial and administratively reset passwords must be changed before management access is enabled.
- Password changes increment a credential version, revoke every old session, and issue a new token in the same transaction.
- Only the SHA-256 hash of a session token is stored in the database.
- Session cookies use `HttpOnly`, `SameSite=Strict`, and an optional `Secure` flag.
- Login attempts are atomically reserved independently per client address and account, preventing concurrent bypasses.
- `X-Forwarded-For` is used only when the immediate peer belongs to the configured trusted-proxy list.
- Unknown accounts still execute a bcrypt comparison to reduce timing differences.
- State-changing requests validate the `Origin` header when it is present.
- Nginx commands use fixed arguments and never invoke a shell, bound execution time, and terminate the command process group on Unix when a timeout expires. Process commands configure `WaitDelay` so inherited output pipes cannot hang cleanup.
- Proxy host fields are checked against allow-list validation rules. Framework-managed and hop-by-hop header names are reserved.
- Advanced Nginx directives are restricted to an allowlist and rendered only inside the managed location block.
- HTTPS upstreams use SNI and certificate verification by default. Verification requires a non-empty PEM CA bundle because Nginx does not automatically use the operating-system trust store; verification must be explicitly disabled if no bundle is available.
- ACME certificates use DNS-01 validation through the Cloudflare API. The API token is supplied through the environment, is redacted from returned errors, and is never stored in SQLite. Certificate private keys are written with `0600` permissions under the data directory.
- Proxy hosts may assign only issued certificates whose domain patterns cover all host domains. Wildcards follow TLS semantics and cover exactly one leftmost label. Certificates in use cannot be deleted.
- Certificates expiring within 30 days are renewed by a background scheduler, and Nginx is reloaded after successful renewal. Failed renewals retain the existing issued certificate and record a bounded last-error message.
- Access Lists restrict proxy host locations using ordered Nginx `allow`/`deny` rules, an implicit `deny all`, `satisfy any|all`, and optional HTTP Basic Authentication. The generated htpasswd file is written atomically to `<data-dir>/access-lists/<id>/htpasswd`; passwords are never returned by the API. `Authorization` is stripped upstream unless Pass Auth is enabled. Access lists in use cannot be deleted, and host mutations preflight the complete rendered configuration.
- Configuration files are written atomically.
- `nginx -T` and an exact, canonicalized expanded-configuration include check always run before a commit and reload.
- Nginx standard output and stderr are captured separately; only bounded diagnostics are logged or returned. Candidate preflight uses staged files and a temporary main configuration instead of writing candidates to the live include path.
- Sensitive values are not written to logs.
- Platform defaults use `/etc/nginx` paths on Unix and `C:\nginx\conf` paths on Windows; Windows requires an explicit CA bundle when upstream verification is enabled.

## 7. Deployment

Example systemd unit:

```ini
[Unit]
Description=quietgateway proxy manager
After=network-online.target nginx.service

[Service]
Type=simple
User=quietgateway
Group=quietgateway
ExecStart=/opt/quietgateway/quietgateway serve --data-dir /var/lib/quietgateway
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

The application listens on `127.0.0.1:8090` by default. For public access, place it behind Nginx, terminate TLS there, set `QUIETGATEWAY_SECURE_COOKIE=true`, and configure `QUIETGATEWAY_TRUSTED_PROXIES` with the addresses of the trusted reverse proxies. The Debian package also includes a `quietgateway.service` systemd unit and an example environment file under `/etc/quietgateway/quietgateway.env.example`. The packaged service uses `/var/lib/quietgateway` as its data directory, reads optional settings from `/etc/quietgateway/quietgateway.env`, and runs as root so it can update `/etc/nginx` and reload Nginx.

The previous default listener was `:8090`. Existing deployments that require direct external access must set `QUIETGATEWAY_LISTEN=0.0.0.0:8090` explicitly.

## 8. Scalability limits

This MVP is designed for a single instance with low-to-medium traffic and local Nginx management. Multi-instance deployments, distributed locking, centralized audit logs, and high-traffic scenarios require additional design work.
