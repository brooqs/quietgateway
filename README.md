# npm-go

A Go + JavaScript + HTML reverse proxy management panel inspired by Nginx Proxy Manager, built with an embedded UI and delivered as a single binary.

> npm-go is an independent implementation. It is not endorsed or supported by Nginx, Inc. or the Nginx Proxy Manager project.

## Current scope

- Web panel embedded directly into a single Go binary
- Administrator authentication and hashed cookie-based sessions
- Mandatory password change for initial and reset passwords, with session-token rotation
- Atomic per-client and per-account login rate limiting with trusted-proxy support
- Proxy host records stored in SQLite
- Create, list, update, and delete proxy hosts
- Custom upstream headers and allowlisted advanced Nginx directives
- Deterministic Nginx configuration generation
- Nginx validation with `nginx -T`, include verification, and controlled reload
- SNI and certificate verification for HTTPS upstreams
- Let's Encrypt certificates with Cloudflare DNS-01 validation, including wildcard certificates and automatic renewal
- HTTPS proxy hosts with optional HTTP-to-HTTPS redirection
- Access Lists with ordered IP allow/deny rules and HTTP Basic Authentication
- Web Settings panel for ACME/Cloudflare configuration and system information
- Debian packaging with a systemd service unit
- Vanilla HTML, CSS, and JavaScript frontend with no runtime Node.js dependency

Documentation:

- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [VPN-first private gateway design](docs/DESIGN-VPN-FIRST.md)

## Requirements

- Go 1.25 or newer
- Nginx for local Nginx management mode
- The API and UI can run without Nginx for development

## Quick start

```bash
go run ./cmd/npm-go --data-dir ./data --manage-nginx=false
```

Open `http://127.0.0.1:8090`. The initial administrator password is printed to the terminal on the first run. The administrator must replace this temporary password before any management API is available.

To provide an explicit initial administrator password:

```bash
NPM_GO_ADMIN_EMAIL=admin@example.com \
NPM_GO_ADMIN_PASSWORD='a-strong-temporary-password' \
go run ./cmd/npm-go --data-dir ./data --manage-nginx=false
```

The initial password is still marked for mandatory rotation, even when it is supplied explicitly.

## Build

```bash
make build
./dist/npm-go serve --data-dir ./data
```

Static Linux binary example:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags='-s -w' \
  -o dist/npm-go-linux-amd64 ./cmd/npm-go
```

The `serve` command is optional; `npm-go --data-dir ./data` is equivalent.

### Debian packages and Gitea releases

Releases are automated by the Gitea Actions workflow at `.gitea/workflows/release.yml`. Pushing a tag matching `v*` runs the tests and invokes GoReleaser to build and publish:

- `npm-go_<version>_amd64.deb`
- `npm-go_<version>_arm64.deb`
- `checksums.txt`

Only Debian packages are produced in this initial packaging stage; snapshots can be built locally with GoReleaser v2:

```bash
goreleaser release --snapshot --clean
```

To create a release from Gitea:

```bash
git tag v0.1.0
git push origin v0.1.0
```

The workflow needs an online Gitea Actions runner and uses the job token exposed as `secrets.GITEA_TOKEN`. Install a downloaded package on Debian/Ubuntu with:

```bash
sudo apt install ./npm-go_<version>_amd64.deb
```

The package installs `/usr/bin/npm-go`, documentation under `/usr/share/doc/npm-go/`, the `npm-go.service` systemd unit, and `/etc/npm-go/npm-go.env.example`. It does not modify Nginx configuration or start the service automatically.

### systemd service

After installing the Debian package, prepare the environment file and start the service:

```bash
sudo cp /etc/npm-go/npm-go.env.example /etc/npm-go/npm-go.env
sudo chmod 600 /etc/npm-go/npm-go.env
sudo editor /etc/npm-go/npm-go.env
sudo systemctl enable --now npm-go
sudo systemctl status npm-go
```

The packaged unit runs `/usr/bin/npm-go serve --data-dir /var/lib/npm-go` and reads optional settings from `/etc/npm-go/npm-go.env`. Set `NPM_GO_LISTEN=0.0.0.0:8090` in that file if the panel must be reachable from the LAN; the default remains loopback-only. The service runs as root because it must write Nginx include files and reload the local Nginx service. If you previously ran npm-go manually using `/root/.config/npm-go`, stop the manual process and copy that data directory to `/var/lib/npm-go` before enabling the service.

Common service commands:

```bash
sudo systemctl start npm-go
sudo systemctl stop npm-go
sudo systemctl restart npm-go
sudo journalctl -u npm-go -f
```

## Migrating from Nginx Proxy Manager

### Web UI import with host selection

Administrators can import directly from the panel:

1. Open **Proxy Host'ları → NPM'den İçe Aktar**.
2. Upload the Nginx Proxy Manager `database.sqlite` file and click **Veritabanını Oku**.
3. The preview lists every active NPM proxy host with its domains, forward target, SSL state, and any compatibility warnings. Hosts that conflict with existing npm-go domains or have invalid fields are disabled with a reason.
4. Uncheck any hosts you do not want to import, then click **Seçilenleri İçe Aktar**.

Previewing only reads the uploaded database and does not modify npm-go. The file is re-uploaded during the final step (maximum 64 MiB), and only selected hosts are persisted. Imported certificates and the updated Nginx configuration are applied automatically. NPM Let's Encrypt certificate files still require the CLI `--letsencrypt-dir` option described below; the web flow imports custom PEM certificates from the database and creates renewal placeholders for the others.

### CLI import

The `import-npm` command reads an Nginx Proxy Manager SQLite database in read-only mode and imports active proxy hosts and certificates into an existing or new npm-go data directory. Stop the npm-go service before importing and back up the target data directory first.

```bash
sudo systemctl stop npm-go
sudo npm-go import-npm \
  --source ./database.sqlite \
  --data-dir /var/lib/npm-go \
  --email admin@example.com \
  --dry-run
```

Review the report, then run without `--dry-run`:

```bash
sudo npm-go import-npm \
  --source ./database.sqlite \
  --data-dir /var/lib/npm-go \
  --email admin@example.com
sudo systemctl start npm-go
```

What is imported:

- Active proxy hosts (`is_deleted = 0`), their domains, forward scheme/host/port, enabled state, WebSocket setting, and allowlisted `advanced_config` directives.
- Custom certificates whose PEM certificate and private key are stored in NPM's `certificate.meta` field. Certificate domains are taken from the certificate SAN when available.
- Let's Encrypt certificate metadata as renewal placeholders when certificate files are not supplied.
- When NPM's Let's Encrypt files are available (for example from a Docker volume), pass `--letsencrypt-dir` pointing to `/etc/letsencrypt` or `/etc/letsencrypt/live`. npm-go looks for `npm-<source-id>/fullchain.pem` and `privkey.pem` and imports issued certificates so hosts can keep their TLS assignment.

```bash
docker cp <npm-container>:/etc/letsencrypt ./npm-letsencrypt
sudo npm-go import-npm \
  --source ./database.sqlite \
  --data-dir /var/lib/npm-go \
  --letsencrypt-dir ./npm-letsencrypt \
  --email admin@example.com
```

Behavior and limitations:

- Deleted NPM records are skipped. Re-running the import skips certificates and domains that already exist in npm-go.
- NPM users, password hashes, and sessions are not imported. Manage the npm-go administrator with the normal bootstrap and `reset-password` flows.
- Access lists, custom locations, proxy caching, exploit blocking, HSTS, the HTTP/2 toggle, and forwarded-proto trust are not represented yet; the importer imports the base host and prints warnings for those features.
- Unsupported `advanced_config` directives are skipped with a warning instead of bypassing npm-go's directive allowlist.
- Hosts referencing a certificate that is not yet issued are imported without SSL and with a warning. Renew the placeholder certificate in the **Sertifikalar** screen (with `NPM_GO_CLOUDFLARE_API_TOKEN` configured), then assign it to those hosts.
- NPM DNS provider credentials are never imported or copied into npm-go; configure `NPM_GO_CLOUDFLARE_API_TOKEN` in the service environment instead.

## Password recovery

An administrator can reset a password from the command line. The password is read from `NPM_GO_ADMIN_PASSWORD` so it is not exposed in command-line arguments. If the environment variable is empty, a temporary password is generated and printed once.

```bash
NPM_GO_ADMIN_PASSWORD='a-new-temporary-password' \
  ./dist/npm-go reset-password \
  --data-dir ./data \
  --email admin@example.com
```

The reset increments the account credential version, revokes every active session, and requires the temporary password to be changed after the next login. Reset only reads the data-directory and administrator-email settings, so unrelated server configuration cannot block recovery.

## Configuration

| Environment variable | Default | Description |
|---|---:|---|
| `NPM_GO_LISTEN` | `127.0.0.1:8090` | API and UI listen address |
| `NPM_GO_DATA_DIR` | user config directory | SQLite and runtime data directory |
| `NPM_GO_ADMIN_EMAIL` | `admin@example.com` | Initial administrator email |
| `NPM_GO_ADMIN_PASSWORD` | generated | Initial or reset administrator password |
| `NPM_GO_NGINX_BINARY` | `nginx` | Nginx executable path |
| `NPM_GO_NGINX_CONFIG` | `/etc/nginx/nginx.conf` (`C:\nginx\conf\nginx.conf` on Windows) | Main Nginx configuration file |
| `NPM_GO_NGINX_INCLUDE_DIR` | `/etc/nginx/conf.d` (`C:\nginx\conf\conf.d` on Windows) | Directory for generated configuration |
| `NPM_GO_NGINX_CA_BUNDLE` | `/etc/ssl/certs/ca-certificates.crt` on Linux, `/etc/ssl/cert.pem` on macOS, empty on Windows | PEM CA bundle used to verify HTTPS upstreams |
| `NPM_GO_NGINX_VERIFY_UPSTREAM_TLS` | `true` | Verifies HTTPS upstream certificates; SNI is always enabled |
| `NPM_GO_MANAGE_NGINX` | `true` | Enables Nginx configuration generation and reload |
| `NPM_GO_SESSION_TTL` | `24h` | Session lifetime |
| `NPM_GO_SECURE_COOKIE` | `false` | Set to `true` when the service is only available over HTTPS |
| `NPM_GO_TRUSTED_PROXIES` | empty | Comma-separated proxy IP addresses or CIDRs allowed to supply `X-Forwarded-For` |
| `NPM_GO_CLOUDFLARE_API_TOKEN` | empty | Default Cloudflare API token with Zone:Read and DNS:Edit permissions for ACME DNS-01; a token saved from Settings overrides it |
| `NPM_GO_ACME_STAGING` | `false` | Initial Let's Encrypt staging selection; can be changed from Settings |
| `NPM_GO_ACME_DNS_RESOLVERS` | `1.1.1.1:53,8.8.8.8:53` | Initial recursive resolvers used for ACME DNS-01 checks; can be changed from Settings |

Most settings are also available as command-line flags. Run the binary with `--help` to list them. Malformed environment values stop startup instead of silently selecting a fallback. An explicitly configured CA bundle must point to an accessible regular file.

Nginx does not automatically use the operating-system trust store for upstream verification. When upstream TLS verification is enabled, npm-go therefore requires a non-empty PEM CA bundle and stops startup if none is configured. Windows has no implicit bundle path, so configure `NPM_GO_NGINX_CA_BUNDLE` (or `--nginx-ca-bundle`) with a PEM file, or explicitly set `NPM_GO_NGINX_VERIFY_UPSTREAM_TLS=false` / `--nginx-verify-upstream-tls=false` when verification cannot be provided.

When npm-go runs behind a reverse proxy, configure `NPM_GO_TRUSTED_PROXIES` with the proxy addresses. Forwarded client addresses are accepted only from a trusted immediate peer and are parsed from right to left. Untrusted peers cannot spoof the login rate-limit key by setting `X-Forwarded-For`.

> The default listener changed from `:8090` to `127.0.0.1:8090`. Set `NPM_GO_LISTEN=0.0.0.0:8090` explicitly for deployments that intentionally require direct network access.

## Architecture overview

```text
Browser → Go API → SQLite
             └────→ Nginx config renderer → nginx -T → include check → reload
```

Web assets are embedded with `go:embed`. Running the application does not require Node.js, npm, or a separate web server.

All proxy host mutations are serialized. Before a candidate is committed, npm-go renders it into an isolated staging directory with a temporary copy of the main configuration and validates it there. The database write, complete host snapshot, atomic Nginx file write, final validation, and reload then occur under the same mutation lock so concurrent requests cannot publish stale configuration or expose a failed candidate on the live include path.

## Nginx integration

The application writes the generated configuration to:

```text
$NPM_GO_NGINX_INCLUDE_DIR/npm-go.conf
```

The main Nginx configuration must include the managed directory. A typical Debian/Ubuntu configuration already contains:

```nginx
http {
    include /etc/nginx/conf.d/*.conf;
}
```

Before every reload, npm-go runs:

```bash
nginx -T -c /etc/nginx/nginx.conf
```

The expanded configuration must contain an exact configuration-file marker for the generated path after path canonicalization. Configuration warnings that indicate conflicting server names or listen options are treated as failures. Standard output and diagnostics are captured separately, and only bounded stderr diagnostics are returned. If candidate preflight validation fails, the live generated file is never replaced. If a publish test or reload fails, the previously generated configuration is restored and the running Nginx configuration is left untouched.

Nginx commands use a fixed executable and separate arguments. They never invoke a shell. Commands have bounded execution time, and on Unix the entire command process group is terminated on timeout so descendant processes cannot keep output pipes open indefinitely.

## TLS certificates with Cloudflare DNS-01

Certificate issuance uses Let's Encrypt ACME DNS-01 through Cloudflare. Configure a Cloudflare API token with **Zone:Read** and **DNS:Edit** permissions for the managed zones, then set it in the service environment:

```bash
NPM_GO_CLOUDFLARE_API_TOKEN='your-cloudflare-api-token'
```

The token is read from the environment or a protected secret file, and is never stored in SQLite. Use `--acme-staging` or `NPM_GO_ACME_STAGING=true` while testing against the Let's Encrypt staging directory. DNS-01 zone discovery and propagation checks use public resolvers (`1.1.1.1:53,8.8.8.8:53`) by default so a local DNS forwarder that drops SOA/NS records cannot cause the zone to be misdetected; override this with `NPM_GO_ACME_DNS_RESOLVERS` or `--acme-dns-resolvers` if required. The panel's **Sertifikalar** section creates and renews certificates; certificate and private key files are stored under `<data-dir>/certificates/<id>/` with restrictive permissions.

### Settings panel

The **Ayarlar** section manages ACME and Cloudflare settings without restarting the service:

- Default ACME contact email (prefilled when issuing certificates)
- Let's Encrypt staging toggle
- ACME DNS resolvers (persisted in SQLite)
- Cloudflare API token, write-only in the API; when saved from the panel it is stored in `<data-dir>/secrets/cloudflare-api-token` with `0600` permissions and overrides `NPM_GO_CLOUDFLARE_API_TOKEN`. Removing the stored token falls back to the environment variable.
- Read-only system information: version, data directory, Nginx management state, Nginx config paths, and upstream TLS verification setting.

Changes take effect immediately for subsequent certificate issuance/renewal; provider settings are updated atomically under the certificate lock. The token value is never returned by the API.

Wildcard certificates require both the wildcard and the apex domain when the apex must also be served:

```text
*.example.com
example.com
```

A wildcard certificate covers exactly one leftmost label: `*.example.com` covers `app.example.com`, but not `example.com` or `a.b.example.com`. Assign a certificate to a proxy host from the host dialog. When **HTTP'yi HTTPS'e yönlendir** is enabled, Nginx listens on ports 80 and 443 and redirects HTTP requests to HTTPS; otherwise it proxies both schemes. Nginx management must be enabled for TLS hosts. Certificates expiring within 30 days are renewed automatically by a background scheduler every 12 hours, and Nginx is reloaded after a successful renewal.

## Access Lists

Access Lists protect proxy hosts with reusable IP rules, HTTP Basic Authentication users, or both. Manage them from the **Access List'ler** section and assign one to a proxy host from the host dialog.

- **IP rules** support IPv4/IPv6 addresses, CIDR ranges, and `all`, with `allow` or `deny` order. Nginx evaluates rules in order and npm-go appends an implicit `deny all;` at the end when IP rules exist.
- **Users** are HTTP Basic Authentication credentials. Passwords must be 8–128 characters and are stored as `{SHA}` htpasswd hashes in the generated auth file under `<data-dir>/access-lists/<id>/htpasswd` with restrictive permissions.
- **Satisfy Any** allows a request when either the IP rule or Basic Authentication succeeds. When disabled, every configured check must pass.
- **Pass Auth** forwards the accepted `Authorization` header to the upstream service. It is off by default; npm-go strips the header before proxying when Basic Authentication is enabled so credentials are not leaked to backends.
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

The web UI loads locale files embedded from `internal/ui/assets/locales/<code>.json`. Turkish and English are bundled by default, and the language selector in the login screen and sidebar remembers the chosen language in `localStorage`.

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
- The default listener is loopback-only. Public deployments should use Nginx for TLS termination and set `NPM_GO_SECURE_COOKIE=true`.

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

## License

No open-source license has been selected yet. Add a `LICENSE` file before distributing the project publicly.
