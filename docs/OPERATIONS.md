# Operations and troubleshooting

This guide covers day-2 operation of the hub and edge nodes: service management, logs, recovery, API endpoints and common failure modes. For installation and configuration see [INSTALL.md](INSTALL.md); for panel workflows see [USER-GUIDE.md](USER-GUIDE.md).

## Service management

On the packaged gateway:

```bash
sudo systemctl status quietgateway
sudo systemctl restart quietgateway
sudo journalctl -u quietgateway -f
```

Installed binaries, units and config paths:

```text
/usr/bin/quietgateway                 hub binary and CLI
/lib/systemd/system/quietgateway.service
/lib/systemd/system/quietgateway-node.service
/etc/quietgateway/quietgateway.env    hub environment (0600 recommended)
/etc/quietgateway/node.env            edge node environment
/var/lib/quietgateway/                hub data directory
/var/lib/quietgateway-node/           edge node data directory
/etc/nginx/conf.d/quietgateway.conf   hub generated Nginx include
```

On an edge node provisioned by the hub:

```bash
sudo systemctl status quietgateway-node
sudo journalctl -u quietgateway-node -f
sudo systemctl restart quietgateway-node
```

The node agent service is enabled by the installer and restarts on failure. Its Node API listens on `QUIETGATEWAY_NODE_LISTEN` from `/etc/quietgateway/node.env` (the provisioner writes `http://<tailnet-ip>:8444`). Never bind it to a public interface.

## Health checks

- `GET /api/health` (unauthenticated): `{"status":"ok","service":"quietgateway","version":"...","time":"..."}`. Use it for systemd/uptime checks.
- Panel API/UI default listener: `127.0.0.1:8090`.
- Nginx status is shown in the top bar and `GET /api/nginx/status`; reload with the top-bar button or `POST /api/nginx/reload`.
- Edge node status: `POST /api/edge-nodes/{id}/test` or `GET /api/node/status` on the node with `Authorization: Bearer <node token>`. The node token is stored at `/var/lib/quietgateway/secrets/edge-node-<id>.token` (`0600`) and is installed into the node's `/var/lib/quietgateway-node/secrets/node-token` (`0600`).

## Data, secrets and backups

Hub data lives in `/var/lib/quietgateway` (or `--data-dir`):

```text
quietgateway.db          SQLite state, settings and 7-day metric history
certificates/<id>/       fullchain.pem and privkey.pem (0600 key)
access-lists/<id>/htpasswd
secrets/
  cloudflare-api-token   panel-saved Cloudflare token (env fallback possible)
  headscale-api-key      Headscale API key
  edge-ssh-key           hub-wide Ed25519 SSH management key
  edge-node-<id>.token   edge node bearer tokens
  pppoe-password         PPPoE WAN password
  wireguard-server.key   optional WireGuard private key
  knock-ports            UDP knock sequence JSON
```

Back up the whole directory plus `/etc/quietgateway/quietgateway.env`. Directory permissions should be `0750` (or `0700`) and secret files `0600`. See [INSTALL.md](INSTALL.md#backup-upgrade-and-rollback) for backup/upgrade/restore commands.

SQLite runs in WAL mode. Use `sqlite3 quietgateway.db ".backup '/path/backup.db'"` for an online consistent copy if you have the `sqlite3` CLI available; otherwise stop the service briefly for a file copy. Metric samples older than 7 days are pruned automatically every hour.

## Recovering access

### Reset the administrator password

The reset reads the new password from `QUIETGATEWAY_ADMIN_PASSWORD` so it is not exposed in shell history/argv. If empty, a temporary password is generated and printed once.

```bash
sudo systemctl stop quietgateway
sudo QUIETGATEWAY_ADMIN_PASSWORD='a-strong-temporary-password' \
  quietgateway reset-password --data-dir /var/lib/quietgateway --email admin@example.com
sudo systemctl start quietgateway
```

The reset increments the credential version, revokes all sessions and forces a password change on the next login. It only needs the data directory and admin email, so unrelated configuration errors cannot block recovery.

### Locked out by the firewall

Always keep provider console or another path available before changing firewall modes/allowances. CLI fallbacks from the gateway console:

```bash
sudo quietgateway firewall -action status --data-dir /var/lib/quietgateway
sudo quietgateway firewall -action confirm --data-dir /var/lib/quietgateway
sudo quietgateway firewall -action bootstrap --data-dir /var/lib/quietgateway
sudo quietgateway firewall -action panic --data-dir /var/lib/quietgateway
```

- `confirm` permanently accepts a pending **Private (VPN / Tailscale)** transition.
- `bootstrap` switches to **Local** mode (SSH and HTTP/HTTPS open).
- `panic` deletes the managed `inet quietgateway` nftables table entirely and resets state to local; direct access then depends on your provider/cloud firewall.

If you use private mode remotely over the tailnet, `tailscale0` must be in **Trusted interfaces**; the panel summary shows whether it is. If you rely on SSH knocking, retrieve ports with:

```bash
sudo quietgateway firewall -action knock-ports --data-dir /var/lib/quietgateway
quietgateway knock --host <gateway-ip-or-name> --ports p1,p2,p3
```

### Reset a lost edge node token

If the node token file is lost on the node but present on the hub, re-run **SSH Deploy** for that node (it rewrites the token and env/unit). If both sides are lost, delete and re-register/re-provision the node. Rotating the hub management SSH key in Settings requires installing the new public key on every existing node before deploys/dashboard SSH metrics work again.

## Updating QuietGateway

1. Back up the data directory and remember the current package version.
2. Install the new Debian package: `sudo apt install ./quietgateway_<version>_amd64.deb`.
3. Restart: `sudo systemctl restart quietgateway`.
4. Verify `/api/health`, Nginx status, WAN/PPP, firewall mode and Tailscale/Headscale.
5. Deploy the new binary to edge nodes when needed: the hub pushes the running binary during **SSH Deploy**; the node agent version shown in the UI updates after restart.

The package installs a new `/usr/bin/quietgateway` but does not restart the running service. If you use PPPoE WAN, the unit's `KillMode=process` keeps `pppd` alive across a panel restart/upgrade. Verify `/etc/systemd/system/quietgateway.service.d/` drop-ins (if any) are preserved.

Database migrations are forward-only and apply automatically at startup. If you must roll back to an older binary after a schema change, restore the matching pre-upgrade data backup.

## Firewall, WAN and network runbook

### Firewall state

- The managed ruleset is reapplied at startup from persisted state (`RecoverOnBoot`). If the state row has never been configured (`CreatedAt` zero on a fresh install), no ruleset is applied.
- A pending private-mode transition has a **5-minute deadline**; the in-process timer and 30-second reconciler roll it back to local if not confirmed. The deadline survives restarts.
- Changing WireGuard enabled/port refreshes the firewall ruleset; the UDP allow rule exists only while WireGuard is enabled.
- Trusted interfaces are accepted for both input and forward; trusted networks are accepted and are targets for NAT masquerade when a NAT interface is set.

### WAN (PPPoE)

- `/etc/ppp/peers/quietgateway-wan` is generated with `persist` and LCP echo settings; `/etc/ppp/chap-secrets` gets a managed block while existing entries are preserved.
- Password is in `/var/lib/quietgateway/secrets/pppoe-password` (`0600`).
- `AutoConnect` brings an enabled link up on boot. `pon quietgateway-wan`/`poff` or `pppd call quietgateway-wan` are used by the backend depending on what is installed.
- If the panel is restarted while PPP is up, `pppd` should keep running (`KillMode=process`); verify with `pgrep -a pppd` and `ip -4 addr show ppp0`.
- Firewall NAT: set **NAT interface** to the PPP interface (`ppp0`) and include LAN/tailnet sources in **Trusted networks**.

## Edge node operations

### Provisioning fails

- **Unknown SSH host key:** run **Test connection**, verify the SHA256 fingerprint against your provider console (`ssh-keyscan`), then re-submit with the fingerprint or accept-new host key checked. The hub prefers Ed25519 host keys so fingerprints match `ssh-keyscan -t ed25519`.
- **Permission denied:** install the hub public key from **Settings → Edge Node Management SSH Key** on the VPS (`authorized_keys`), or provide a password/private key once as fallback. The root/user must be able to use `sudo`/root commands because install writes `/usr`, `/etc`, systemd and nginx.
- **Architecture mismatch:** the hub uploads its own binary. Use an `amd64` hub for `amd64` VPS or an `arm64` hub for `arm64` VPS.
- **Headscale step fails:** confirm API URL/login server/API key in Headscale page and that the selected Headscale user exists. Provisioning creates a preauth key and expects `tailscale up` to succeed; check `journalctl -u tailscaled` on the VPS.
- **Node not reachable after deploy:** confirm the node agent listens on the tailnet IP:8444 (`ss -lntp`), the hub can reach it (`curl -H "Authorization: Bearer ..." http://<tailnet-ip>:8444/api/node/status`), and Headscale ACLs allow the hub to `group:edge:8444` (auto-provision adds `group:personal → group:edge:*`).

### Dashboard node metrics missing

Live node metrics use the hub's managed Ed25519 SSH key and stored SSH metadata (`sshHost`, `sshPort`, `sshUser`, `sshHostKey`). If a node has no SSH metadata, run **SSH Deploy** (or install the public key on an older node) once. A fingerprint mismatch means the VPS host key changed or a different key type was pinned; verify and re-deploy. Unreachable SSH shows an error per node; other nodes and hub metrics still render. Collection runs concurrently with an 8-second per-node timeout.

### Node sync failures

- **Sync** pushes hosts/certificates/access lists to `/api/node/apply` with the node bearer token. Check node URL (`http://<tailnet-ip>:8444`), node service and token match.
- The hub materializes certificate/access-list files on the node with `0600`; the node validates its Nginx configuration before reloading and returns an error if `nginx -t` fails.
- A node URL must use an IP address and port; hostnames are rejected to keep the agent bound to the tailnet/private IP.

## Headscale and Tailscale troubleshooting

- **API errors 401/403:** re-enter the Headscale API key (stored write-only at `secrets/headscale-api-key`). Headscale's API URL must be reachable from the hub; a common pattern is a tailnet bridge `http://100.64.0.6:8443` → `127.0.0.1:9090`.
- **Users/routes actions fail:** the client resolves user names to numeric IDs and sends numeric IDs where required by Headscale v0.29.x. Check Headscale version and logs if the API shape differs.
- **Tailnet reachable by ping but DNS fails:** MagicDNS forwards to the resolvers in the policy/Headscale DNS config (for example `100.64.0.4`, `100.64.0.6`). Ensure ACL rules allow port 53 to those resolvers for the relevant group/user, and that the resolver host actually listens on that tailnet IP (`ss -lnup | grep :53`). Gateway `tailscaled` logs `Drop ... no rules matched` identify ACL misses.
- **Peer active but data plane stalls:** mismatched Tailscale versions between peers (for example 1.104.x vs 1.106.x) can leave stale endpoint paths. Upgrade peers to the same current release and restart `tailscaled`.
- **Subnet router route not usable:** enable `--accept-routes` on clients, ensure the advertised subnet route is approved in Headscale node details, and allow the subnet in ACL policy. The mesh wizard advertises and auto-approves local lab subnets for the hub.

## Nginx and certificate troubleshooting

- **Nginx not ready:** check `nginx -T -c /etc/nginx/nginx.conf`, the `include /etc/nginx/conf.d/*.conf;` line, include directory writability and Nginx status detail in the top bar. Use **Reload Nginx** after fixing external issues.
- **502/504 from a proxy host:** verify the forward host/port from the gateway host, check the upstream listens and firewall/trusted interfaces allow it; for edge targets check the node can reach the upstream.
- **Certificate issuance fails:** check Cloudflare token scopes (Zone:Read + DNS:Edit), DNS resolvers reachability and the certificate's last error in the timeline. Try **Settings → Let's Encrypt staging** while testing. A wildcard needs both `*.example.com` and `example.com` if the apex is served.
- **Custom certificate rejected:** ensure it is not expired, the key matches the certificate, and DNS names are valid; the upload accepts separate cert/key fields or a single combined PEM.
- **Edge certificate not served:** certificate changes sync to nodes that reference it in a host; run **Sync** on the node and verify the host is assigned to that node.

## Dashboard and history

- The background collector refreshes the cache every 15 seconds and records one history sample per minute; samples older than 7 days are pruned hourly. A fresh install shows history filling over the first minutes.
- `GET /api/dashboard` returns cached JSON; `POST /api/dashboard/refresh` triggers a fresh collection synchronously; `GET /api/dashboard/history?target=hub|nodeId&hours=1..168` returns downsampled points.
- If the browser shows old UI behavior, check the UI version in the sidebar; the panel detects version mismatch and reloads once.

## Security operations

- Keep the panel behind HTTPS (Nginx/Tailscale) and set `QUIETGATEWAY_SECURE_COOKIE=true`; restrict `QUIETGATEWAY_TRUSTED_PROXIES` to proxies you control.
- Secrets are stored under `secrets/` with `0600` and never returned by the API; rotate exposed tokens/keys by saving a new value in Settings or rotating the management SSH key.
- Never expose an edge node's port 8444 publicly; only bind it to the tailnet/private IP and protect it with its bearer token.
- Prefer disabling WireGuard if you do not use it; the firewall then exposes no WireGuard UDP port.
- Review edge nodes and Headscale ACLs periodically; remove stale nodes and rotate tokens when decommissioning VPS instances.

## API overview

All management endpoints are under `/api` and require the session cookie (plus `Origin` validation on state-changing requests). There are no scoped API tokens yet (planned); do not script against the session cookie as a long-term public API.

| Group | Endpoints |
|---|---|
| Health | `GET /api/health` |
| Dashboard | `GET /api/dashboard`, `POST /api/dashboard/refresh`, `GET /api/dashboard/history` |
| Auth | `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/password` |
| Proxy hosts | CRUD under `/api/proxy-hosts` |
| Certificates | CRUD under `/api/certificates`, `POST /api/certificates/custom`, `POST /api/certificates/{id}/renew` |
| Access lists | CRUD under `/api/access-lists` |
| Nginx | `GET /api/nginx/status`, `POST /api/nginx/reload` |
| WireGuard | `/api/wireguard/config`, `/api/wireguard/peers`, `/api/wireguard/status` |
| Firewall | `/api/firewall/status`, `mode`, `secure/confirm`, `close-ssh`, `allowances` |
| WAN | `/api/wan/config`, `up`, `down`, `status` |
| Headscale | status/config/overview/nodes/users/preauthkeys/policy/register/local/advertise |
| Edge nodes | `/api/edge-nodes`, `{id}/test`, `{id}/sync`, `{id}/deploy`, `preflight`, `provision`, `/api/edge-ssh-key` (and rotate), `{id}/ssh-key` |
| Import | `POST /api/import-npm/preview`, `POST /api/import-npm/commit` |

Response bodies use camelCase JSON fields; secrets and private key material are omitted or redacted. A `401` returns to the login screen; `412`/`password_change_required` requires changing the temporary password first.

## Log locations

- Hub service logs: `journalctl -u quietgateway` (HTTP requests, apply warnings, certificate renewals, errors).
- Nginx logs: standard `/var/log/nginx/` on the hub/node; the generated config uses Nginx's normal access/error logging.
- Edge agent logs: `journalctl -u quietgateway-node`.
- Tailscale logs: `journalctl -u tailscaled` on hub, node or Headscale host.
- PPP logs: `journalctl -u quietgateway` and `/var/log/ppp*` depending on distro; `pppd` output may also go to syslog.
- Firewall: inspect with `sudo nft list table inet quietgateway`; do not edit table rules manually because QuietGateway overwrites them on apply/boot recovery.
