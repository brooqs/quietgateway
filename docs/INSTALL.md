# Installation

QuietGateway ships as a single Go binary with an embedded web UI and SQLite database. The recommended production installation on Debian/Ubuntu is the signed Debian package, which installs `/usr/bin/quietgateway` and a systemd unit. Nginx remains an external dependency.

## Requirements

| Component | Requirement |
|---|---|
| Operating system | Linux for Nginx management, firewall, WAN, WireGuard and edge-node agent features. The API/UI can run on macOS/Windows for development with Nginx management disabled. |
| Go | Go 1.26 or newer only when building from source. Prebuilt packages do not need Go. |
| Nginx | Installed and running for local proxy hosting. QuietGateway writes `/etc/nginx/conf.d/quietgateway.conf` and reloads Nginx. |
| Privileges | The hub service runs as `root` because it writes Nginx configuration under `/etc/nginx`, manages nftables/PPP/WireGuard and reads `0600` secret files. |
| Network tools | `nftables` for the firewall; `ppp`/`pppd` for PPPoE WAN; kernel WireGuard for the optional WireGuard module. Tailscale is required for mesh/subnet-router features. |
| Edge nodes | Linux VPS with SSH access, `apt-get`, nginx, Tailscale (installed automatically during provisioning), and the matching CPU architecture (`amd64` or `arm64`) for the hub binary. |
| Database | Pure-Go SQLite; no external database or Node.js runtime is required. |

Open these ports on the host firewall/provider security group as needed:

- `80` and `443` for proxied HTTP/HTTPS (unless you use firewall private mode)
- `8090` only if the panel must be reached directly on a private address; prefer loopback behind Nginx or access over the tailnet
- WireGuard UDP port only when the optional WireGuard module is enabled
- UDP knock ports only when firewall private mode is active (discovered with `quietgateway firewall -action knock-ports`)

## Install from a Debian package

Download the latest package from GitHub releases and install it:

```bash
VERSION=$(curl -sIL -o /dev/null -w '%{url_effective}' \
  https://github.com/brooqs/quietgateway/releases/latest | sed 's#.*/tag/v##')
curl -LO "https://github.com/brooqs/quietgateway/releases/download/v${VERSION}/quietgateway_${VERSION}_amd64.deb"
curl -LO "https://github.com/brooqs/quietgateway/releases/download/v${VERSION}/checksums.txt"
sha256sum --check --ignore-missing checksums.txt
sudo apt install "./quietgateway_${VERSION}_amd64.deb"
```

For ARM servers use `quietgateway_${VERSION}_arm64.deb`. The package installs:

- `/usr/bin/quietgateway`
- `/lib/systemd/system/quietgateway.service`
- `/lib/systemd/system/quietgateway-node.service` (edge node agent unit)
- `/etc/quietgateway/quietgateway.env.example` and `/etc/quietgateway/node.env.example`
- docs under `/usr/share/doc/quietgateway/`

The package does **not** start or enable the service automatically.

### Configure the environment

```bash
sudo cp /etc/quietgateway/quietgateway.env.example /etc/quietgateway/quietgateway.env
sudo chmod 600 /etc/quietgateway/quietgateway.env
sudo editor /etc/quietgateway/quietgateway.env
```

Common values:

```bash
# Panel listener. Default is loopback-only 127.0.0.1:8090.
QUIETGATEWAY_LISTEN=127.0.0.1:8090

# Set true when the panel is only accessed through HTTPS.
QUIETGATEWAY_SECURE_COOKIE=true

# Public resolvers used for ACME DNS-01 propagation checks.
QUIETGATEWAY_ACME_DNS_RESOLVERS=1.1.1.1:53,8.8.8.8:53

# Prefer saving the Cloudflare token in the panel; this environment
# variable is a fallback for first boot or unattended installs.
# QUIETGATEWAY_CLOUDFLARE_API_TOKEN=
```

Then enable and start the hub:

```bash
sudo systemctl enable --now quietgateway
sudo systemctl status quietgateway
```

The packaged unit runs:

```text
/usr/bin/quietgateway serve --data-dir /var/lib/quietgateway
```

`KillMode=process` is intentional: the panel can be restarted or upgraded without terminating the managed `pppd` WAN process. Do not remove that setting if you use PPPoE WAN management.

## First login

Open `http://127.0.0.1:8090` (or your LAN/tailnet address if configured). The default admin email is `admin@example.com` unless `QUIETGATEWAY_ADMIN_EMAIL`/`--admin-email` was set.

On the first run, QuietGateway generates a temporary password and prints it to the terminal/journal. If you set `QUIETGATEWAY_ADMIN_PASSWORD`, that temporary password is still marked for mandatory rotation.

```bash
sudo journalctl -u quietgateway -n 100 --no-pager
```

Sign in and change the password immediately. The management API and UI stay locked behind the mandatory password-change dialog until the new password is saved.

## Nginx integration

QuietGateway expects Nginx to include its managed configuration directory. On Debian/Ubuntu the default `/etc/nginx/nginx.conf` usually contains:

```nginx
http {
    include /etc/nginx/conf.d/*.conf;
}
```

QuietGateway writes:

```text
/etc/nginx/conf.d/quietgateway.conf
```

Before applying a change it renders a candidate into an isolated staging directory, runs `nginx -T -c ...`, verifies the include marker and canonical paths, then atomically writes the live file and reloads Nginx. If validation or reload fails, the previous generated file is restored.

If your Nginx setup uses different paths, set `QUIETGATEWAY_NGINX_CONFIG` and `QUIETGATEWAY_NGINX_INCLUDE_DIR`, or pass `--nginx-config`/`--nginx-include-dir`.

## Exposing the panel safely

Keep the default loopback listener and put Nginx (or a TLS-terminating reverse proxy) in front of it. A minimal server block:

```nginx
server {
    listen 443 ssl;
    server_name gateway.example.com;
    ssl_certificate     /etc/nginx/ssl/gateway.example.com.pem;
    ssl_certificate_key /etc/nginx/ssl/gateway.example.com.key;

    location / {
        proxy_pass http://127.0.0.1:8090;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Set these service environment values when using a trusted reverse proxy:

```bash
QUIETGATEWAY_LISTEN=127.0.0.1:8090
QUIETGATEWAY_SECURE_COOKIE=true
QUIETGATEWAY_TRUSTED_PROXIES=127.0.0.1
```

Only add proxy addresses/CIDRs to `QUIETGATEWAY_TRUSTED_PROXIES` that you control; forwarded client addresses are trusted only from those peers. On a headless homelab, exposing the panel over the Tailscale/Headscale tailnet address is another convenient option.

## Run from source / development

```bash
go run ./cmd/quietgateway --data-dir ./data --manage-nginx=false
```

Build a local binary:

```bash
make build
./dist/quietgateway serve --data-dir ./data
```

Static Linux build example:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags='-s -w' \
  -o dist/quietgateway-linux-amd64 ./cmd/quietgateway
```

The `serve` subcommand is optional; `quietgateway --data-dir ./data` is equivalent.

## Configuration reference

Flags override environment variables. `QUIETGATEWAY_*` environment variables are read at startup; panel settings for ACME/Cloudflare override environment defaults after login.

| Environment variable / flag | Default | Purpose |
|---|---|---|
| `QUIETGATEWAY_LISTEN` / `--listen` | `127.0.0.1:8090` | API and UI listen address |
| `QUIETGATEWAY_DATA_DIR` / `--data-dir` | user config dir; `/var/lib/quietgateway` in package | SQLite, certificates, secrets and history storage |
| `QUIETGATEWAY_ADMIN_EMAIL` / `--admin-email` | `admin@example.com` | Initial administrator email |
| `QUIETGATEWAY_ADMIN_PASSWORD` / `--admin-password` | generated | Initial/reset password; mandatory rotation still applies |
| `QUIETGATEWAY_NGINX_BINARY` / `--nginx-binary` | `nginx` | Nginx executable |
| `QUIETGATEWAY_NGINX_CONFIG` / `--nginx-config` | `/etc/nginx/nginx.conf` | Main Nginx config used for validation |
| `QUIETGATEWAY_NGINX_INCLUDE_DIR` / `--nginx-include-dir` | `/etc/nginx/conf.d` | Directory containing `quietgateway.conf` |
| `QUIETGATEWAY_MANAGE_NGINX` / `--manage-nginx` | `true` | Enable generation, validation and reload |
| `QUIETGATEWAY_NGINX_VERIFY_UPSTREAM_TLS` / `--nginx-verify-upstream-tls` | `true` | Verify HTTPS upstream certificates; SNI is always sent |
| `QUIETGATEWAY_NGINX_CA_BUNDLE` / `--nginx-ca-bundle` | OS CA bundle | PEM CA bundle for HTTPS upstream validation. Required when verification is enabled and no default exists |
| `QUIETGATEWAY_SESSION_TTL` / `--session-ttl` | `24h` | Session lifetime |
| `QUIETGATEWAY_SECURE_COOKIE` / `--secure-cookie` | `false` | Set `Secure` on session cookies; enable behind HTTPS |
| `QUIETGATEWAY_TRUSTED_PROXIES` / `--trusted-proxies` | empty | Comma-separated proxy IP/CIDRs allowed to supply `X-Forwarded-For` |
| `QUIETGATEWAY_CLOUDFLARE_API_TOKEN` | empty | Fallback Cloudflare token for ACME DNS-01; Settings panel token takes precedence |
| `QUIETGATEWAY_ACME_STAGING` / `--acme-staging` | `false` | Use Let's Encrypt staging for testing |
| `QUIETGATEWAY_ACME_DNS_RESOLVERS` / `--acme-dns-resolvers` | `1.1.1.1:53,8.8.8.8:53` | Recursive resolvers for zone discovery and propagation checks |

`QUIETGATEWAY_NGINX_BINARY`, `QUIETGATEWAY_NGINX_CONFIG` and `QUIETGATEWAY_NGINX_INCLUDE_DIR` are required when Nginx management is enabled. Malformed values stop startup instead of silently falling back.

## Edge node agent installation

The hub can provision edge nodes over SSH automatically. The provisioned node runs:

```text
/usr/bin/quietgateway node --data-dir /var/lib/quietgateway-node
```

Its environment file is `/etc/quietgateway/node.env`:

```bash
QUIETGATEWAY_NODE_LISTEN=100.64.0.11:8444
# Optional explicit token file; the installer writes
# /var/lib/quietgateway-node/secrets/node-token with 0600 instead.
# QUIETGATEWAY_NODE_TOKEN_FILE=/etc/quietgateway/node-token
```

The node API must listen on the tailnet/private address only, never on a public interface. If you install manually, see the edge-node section of the [user guide](USER-GUIDE.md#edge-nodes) and keep the node token secret at `0600`.

## Data directory layout

For the packaged install, data lives under `/var/lib/quietgateway`:

```text
/var/lib/quietgateway/
  quietgateway.db              SQLite database (state, settings, history)
  certificates/<id>/           issued/uploaded certificate and key bundles
  access-lists/<id>/htpasswd   generated Basic Auth files
  secrets/
    cloudflare-api-token       saved Cloudflare token (0600)
    headscale-api-key          saved Headscale API key (0600)
    edge-ssh-key               hub-wide Ed25519 SSH management key (0600)
    edge-node-<id>.token       bearer token for each edge node agent (0600)
    pppoe-password             PPPoE WAN password (0600)
    wireguard-server.key       optional WireGuard server private key (0600)
    knock-ports                firewall port-knock sequence (0600)
```

Secrets are never returned by the API. Back up the whole directory as root and restore file ownership/modes together with the database.

## Backup, upgrade and rollback

### Backup

Stop the service briefly for a consistent SQLite copy, or use SQLite's online backup while running:

```bash
sudo systemctl stop quietgateway
sudo tar -C /var/lib -czf /root/quietgateway-backup-$(date +%F).tgz quietgateway
sudo cp /etc/quietgateway/quietgateway.env /root/quietgateway-env-$(date +%F).bak
sudo systemctl start quietgateway
```

### Upgrade

```bash
sudo apt install ./quietgateway_<new-version>_amd64.deb
sudo systemctl restart quietgateway
```

The package's post-install script reloads systemd but does not restart the service. Database migrations are forward-only and run automatically at startup. Keep the previous backup until you have verified the new version; for rollback reinstall the previous `.deb` and restore the matching data backup if a schema rollback is needed.

### Restore

```bash
sudo systemctl stop quietgateway
sudo rm -rf /var/lib/quietgateway
sudo tar -C /var/lib -xzf /root/quietgateway-backup-YYYY-MM-DD.tgz
sudo chown -R root:root /var/lib/quietgateway
sudo chmod 700 /var/lib/quietgateway /var/lib/quietgateway/secrets
sudo systemctl start quietgateway
```

## CLI commands

```bash
quietgateway serve [flags]                 # run the hub (default)
quietgateway reset-password --data-dir /var/lib/quietgateway --email admin@example.com
quietgateway import-npm --source ./database.sqlite --data-dir /var/lib/quietgateway --email admin@example.com [--dry-run] [--letsencrypt-dir ./live]
quietgateway firewall -action status|bootstrap|secure|confirm|close-ssh|knock-ports|allowances|panic --data-dir /var/lib/quietgateway
quietgateway knock --host <gateway> --ports <p1,p2,p3>
quietgateway node --listen 100.64.0.11:8444 --data-dir /var/lib/quietgateway-node
```

Examples:

```bash
# Check firewall state from the gateway console.
sudo quietgateway firewall -action status --data-dir /var/lib/quietgateway

# Show the UDP knock sequence (root-only; the API never exposes it).
sudo quietgateway firewall -action knock-ports --data-dir /var/lib/quietgateway

# Send the knock sequence from another machine with the binary.
quietgateway knock --host gateway.example.com --ports 21001,21002,21003

# Emergency recovery: remove the managed nftables table and return to local mode.
sudo quietgateway firewall -action panic --data-dir /var/lib/quietgateway
```

Next: read the [user guide](USER-GUIDE.md) for panel workflows, or [operations](OPERATIONS.md) for day-2 runbooks and troubleshooting.
