# User guide

This guide walks through every section of the QuietGateway panel. The UI is available in Turkish and English; labels below use the English names. Use the language and theme selectors on the login screen or in the sidebar at any time.

## Signing in and theme

- Sign in with the administrator email and password created on first run.
- On first login (and after `reset-password`) you must set a new password before any management API becomes available.
- **Theme** can be **Auto**, **Light** or **Dark**. Auto follows the operating system preference live; the choice is stored in the browser and applied before styles load so the panel opens without a light/dark flash.
- Chrome is blocked from caching; the sidebar shows the UI version and a version mismatch automatically refreshes stale tabs.

## First-run setup wizard

On a fresh installation the setup wizard opens automatically after the mandatory first password change. The same wizard can be reopened any time from **Settings → Setup wizard**; reopening never deletes existing configuration.

The wizard is preview-first:

1. **Welcome** — choose where QuietGateway runs (**CGNAT lab**, **public VPS**, **LAN with port forwarding**, **existing tailnet** or **manual**), how you reach the panel (**LAN**, **tailnet**, **public HTTPS** or **loopback/SSH tunnel**) and the mesh plan.
2. **Environment check** — read-only host preflight: interfaces and addresses, default-route/WAN and CGNAT/private/public classification, panel listener, Nginx readiness, firewall mode/trusted allowances, Tailscale/Headscale state, WireGuard and PPPoE WAN status. **Use suggested settings** fills a safe preset; WAN/default-route interfaces are never suggested as trusted.
3. **Admin access & TLS** — optional public domain guidance, ACME email and write-only Cloudflare API token. Listener changes are shown as guidance and never restart the service unattended.
4. **Mesh / Headscale** — connect an existing Headscale (API URL, login server and API key stored as a `0600` secret and never returned), or keep an existing tailnet. Optionally advertise a lab subnet; the wizard calls `tailscale set --advertise-routes` preserving existing routes and auto-approves the new route when Headscale is configured.
5. **Firewall & safety** — choose the starting mode (`keep`, `local`, `private`/VPN or `public`) and preview trusted interfaces, trusted CIDR networks and NAT interface. Private mode keeps the 5-minute confirmation/rollback window. The plan blocks unsafe combinations before applying anything: trusting a WAN/default-route interface, invalid firewall allowances, or a private-mode admin path that would be cut off (for example public HTTPS admin access, or tailnet access without a connected and trusted `tailscale0`).
6. **Review & apply** — review every planned action and warning. Apply runs each section through its existing validated service and reports `applied`, `unchanged`, `warning`, `failed` or `skipped` per section. Private mode shows the pending deadline and a **Confirm firewall** button; if it is not confirmed the firewall rolls back to local automatically.
7. **Finish** — records completion in the non-secret `setup_wizard` setting. Skipping the wizard keeps it incomplete until you finish or skip explicitly, and you can reopen it from Settings.

The wizard never stores tokens or SSH credentials in its state. It is safe to run again: unchanged selections are reported as **unchanged**.

## Dashboard (Overview)

The **Overview** page opens first after login and is assembled by a background collector:

- Snapshots are refreshed every 15 seconds in the background, so the page opens instantly from cache. **Refresh** triggers an on-demand collection immediately.
- **Summary cards** show proxy host counts (active/edge), certificates (ready/expiring), edge nodes online, Tailnet nodes, WAN, and firewall mode. Clicking a card opens the matching section.
- **Hub host** shows hostname, OS, kernel, architecture, uptime, CPU load, memory and disk usage bars.
- **Services** shows status for Nginx, WAN, Firewall, WireGuard, Tailscale and Headscale. Click a service card to jump to its page.
- **Edge nodes** shows each node's live telemetry collected over the managed SSH key: OS, uptime, CPU, memory, disk, nginx/agent state, Tailscale IP, Docker container count, version and last seen. Offline/unreachable nodes are shown independently without blocking the rest of the page.
- **Resource history** stores one sample per minute for the hub and every edge node in SQLite for 7 days. Pick a target and range (**1h**, **6h**, **24h**, **7d**) to view CPU load, memory and disk percentage trends. Large ranges are automatically downsampled for a responsive chart.
- **Certificate timeline** lists certificates sorted by expiry with days remaining.
- **Attention alerts** appear at the top for certificate errors/expiry, WAN outages, pending firewall confirmation, Nginx readiness, Headscale/Tailscale connectivity and node errors/offline state. Click an alert to jump to the relevant section.

The dashboard uses `GET /api/dashboard` for cached reads, `POST /api/dashboard/refresh` for an on-demand refresh and `GET /api/dashboard/history?target=hub|<nodeId>&hours=24` for history.

## Proxy Hosts

**Proxy Hosts** routes one or more domains to an upstream service. A host can target the local Nginx on the hub or a remote edge node.

Create a host with **+ New Proxy Host**:

| Field | Description |
|---|---|
| Name | Friendly label used in the panel |
| Domain names | One per line or comma-separated; supports valid hostnames/wildcards as accepted by Nginx validation |
| Forward scheme | `http` or `https` |
| Forward host / port | Upstream hostname/IP and port (`1-65535`). Hosts on the hub can point to LAN/tailnet addresses or `127.0.0.1` |
| Edge node | **Local (hub)** or an enrolled edge node; assigning a host to an edge node pushes it to that node's agent |
| Websocket support | Enables upgrade headers for WebSocket apps |
| SSL certificate | Optional issued/custom certificate that must cover every host domain |
| Redirect HTTP to HTTPS | Available when a certificate is selected; ports 80 and 443 redirect to HTTPS |
| Access List | Optional reusable IP allow/deny and Basic Auth policy |
| Host enabled | Toggle without deleting the record |
| Custom headers | Extra headers sent to the upstream; reserved/hop-by-hop headers are rejected |
| Advanced Nginx settings | Optional location-level directives from the allowlist, one directive per line ending with `;` (for example `client_max_body_size 50m;` or `proxy_read_timeout 600s;`) |

Custom headers reject framework-managed/hop-by-hop names such as `Host`, `Connection`, `Content-Length`, `Upgrade`, `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Real-IP`. Advanced settings reject context-changing directives (`server`, `location`, `include`, `proxy_pass`, `rewrite`, `return`, raw `proxy_set_header`, etc.) and braces.

Every create/update/delete is validated against a staged Nginx configuration before it is committed. If the final apply or reload fails, the record remains saved with a warning and the previous Nginx include is restored. Use **Reload Nginx** in the top bar to reapply the current snapshot manually. Hosts assigned to an edge node are rendered by the node's Nginx, not the hub's include.

Certificate coverage is checked when saving: a certificate must cover all domains on the host. A wildcard such as `*.example.com` covers one leftmost label but not `example.com` or `a.b.example.com`.

**Import from NPM** (optional): upload an Nginx Proxy Manager `database.sqlite`, preview active hosts, select which rows to import, then commit. The import is read-only against the source and does not import users, DNS tokens or unsupported features. See the [installation guide](INSTALL.md) for the CLI `import-npm` alternative and its limitations.

## Certificates

The **Certificates** page manages TLS bundles.

### Let's Encrypt (Cloudflare DNS-01)

Before issuing, configure a Cloudflare API token with **Zone:Read** and **DNS:Edit** in **Settings**. The token is write-only; it can come from `QUIETGATEWAY_CLOUDFLARE_API_TOKEN` or be saved in the panel under `<data-dir>/secrets/cloudflare-api-token` (`0600`).

- **+ New Certificate**: enter a name, domains, optional ACME email (defaults to the signed-in administrator/Settings email), and create. Wildcard certificates need both `*.example.com` and `example.com` if the apex is also served.
- Issuance runs in the background via Cloudflare DNS-01. Use **Settings → Staging** while testing to avoid Let's Encrypt rate limits.
- Renew is available manually and runs automatically in the background every 12 hours; certificates expiring within 30 days are renewed and Nginx is reloaded after a successful renewal.
- The timeline shows `Ready`, `Error` or `Pending`, expiry date and last error. Errors are redacted for provider URLs, paths and email addresses.

### Custom certificates

**+ Custom Certificate** uploads a PEM chain and private key, or a single combined PEM file containing both. QuietGateway validates the key pair, parses the leaf certificate, extracts SAN/CN domains, rejects expired certificates and checks DNS name validity. The key is stored under `<data-dir>/certificates/<id>/` with `0600` permissions and is never returned by the API. Custom certificates are not auto-renewed by ACME.

A certificate can only be deleted when no proxy host references it.

## Access Lists

**Access Lists** combine ordered client rules and HTTP Basic Authentication:

- **Clients**: ordered `allow`/`deny` rules for IPv4/IPv6 addresses, CIDRs or `all`. Nginx evaluates them in order; an implicit `deny all;` is appended when IP rules exist.
- **Users**: Basic Auth usernames and passwords (8–128 characters) stored as bcrypt hashes in `htpasswd` format under `<data-dir>/access-lists/<id>/htpasswd`.
- **Satisfy Any**: allow when either IP rules or Basic Auth succeeds; when disabled, all configured checks must pass.
- **Pass Auth**: forward the accepted `Authorization` header upstream. Off by default; QuietGateway strips it so credentials are not leaked to backends.

Assign an access list to a host from the Proxy Host dialog. Updating an access list rewrites the auth file and reloads Nginx (and syncs to edge nodes using it). An access list still assigned to a host cannot be deleted. Combined with Basic Auth, always use HTTPS on the host.

## Edge Nodes

Edge nodes are remote VPS servers running the `quietgateway node` agent. The hub keeps the desired state (proxy hosts, certificates, access lists) and pushes it over the node's token-protected API; SSH is used for provisioning and dashboard telemetry.

### 1. Prepare the management SSH key

Open **Settings → Edge Node Management SSH Key**:

- The hub generates one Ed25519 key (`secrets/edge-ssh-key`, `0600`). Every edge node deploy/provision and dashboard metric collection uses it.
- Copy the **public key** and add it to your VPS/provider SSH keys, or run the **install command** on an existing node to append it to `authorized_keys`.
- **Rotate key** replaces the keypair. Existing nodes keep the old key until you install the new public key; deploy/dashboard access will fail for nodes that only trust the old key.

### 2. Provision a VPS (recommended)

Open **Proxy Hosts → Edge Nodes → provision form**:

1. Enter the node name, VPS public IP/SSH host, SSH port (default 22), SSH user (default `root`), SSH password only if the management key is not installed yet, and the Headscale user (default `default`).
2. Click **Test connection**. QuietGateway runs a read-only preflight over SSH: architecture must match the hub binary, and it reports nginx/Tailscale/curl presence plus the SSH host-key fingerprint. If the host key is unknown, verify the fingerprint and re-submit with the fingerprint or accept-new option checked.
3. Click **Deploy and save**. The hub:
   - adds the selected Headscale user to `group:edge`
   - ensures ACL rules for the hub API, tailnet DNS (`100.64.0.4:53`, `100.64.0.6:53`) and advertised lab routes
   - mints a Headscale preauth key, installs nginx/Tailscale if needed, joins the tailnet with `--accept-routes`, and discovers the tailnet IPv4
   - uploads the hub binary, writes the node token (`0600`) and `/etc/quietgateway/node.env`, installs `quietgateway-node.service`, starts the agent and verifies `/api/node/status`
4. The node URL becomes `http://<tailnet-ip>:8444`. The node token is returned once in the dialog; SSH deploy installs it automatically so you normally do not need to copy it manually.

The SSH host/port/user/fingerprint are stored with the node so the dashboard can collect SSH metrics later. Provisioning requires Headscale to be configured and connected in the Headscale page.

### 3. Add a host to an edge node

Edit or create a **Proxy Host**, set **Edge node** to the target node, and choose a certificate if needed. On save the host is persisted on the hub and the desired state is pushed to the node; the node's agent materializes certificates/access lists (files `0600`) and reloads its own Nginx. Certificate or access-list edits also sync nodes that use them. Use **Sync** in the Edge Nodes dialog to force a push; **Test** checks node API reachability and updates version/last seen.

### 4. Manual/advanced node registration

Expand **Advanced: add a node whose tailnet IP is already known** if you installed the agent yourself. Register the URL, use **SSH Deploy** (or copy the node token and `node.env`), then test/sync.

Manual node environment (`/etc/quietgateway/node.env`):

```bash
QUIETGATEWAY_NODE_LISTEN=100.64.0.11:8444
# Optional: QUIETGATEWAY_NODE_TOKEN_FILE=/etc/quietgateway/node-token
```

The agent reads `QUIETGATEWAY_NODE_TOKEN` or `QUIETGATEWAY_NODE_TOKEN_FILE`/`/var/lib/quietgateway-node/secrets/node-token`. Its API exposes `/api/node/status` and `/api/node/apply` with Bearer authentication; bind it only to the tailnet/private address.

### 5. Remove a node

Move or delete proxy hosts assigned to the node first, then delete the node in the Edge Nodes dialog. Deleting the hub record does not uninstall the remote agent; remove the Headscale node/container separately if the VPS is being decommissioned.

## Headscale

The **Headscale** page controls a Headscale v0.29.x REST API reachable from the hub, normally through a tailnet HTTP bridge (for example `http://100.64.0.6:8443` → Headscale `127.0.0.1:9090`).

### Connection

**Connection** (toggle in the page header):

- **API URL**: base URL of the Headscale REST API reachable from the hub.
- **Login server**: HTTPS origin clients use for `tailscale up --login-server`.
- **API key**: write-only; saved as `<data-dir>/secrets/headscale-api-key` (`0600`) and never returned.
- Save tests the connection, checks the API key with the user list and persists the settings.

### Overview, users and nodes

- **Overview** shows Headscale version, users, nodes, online count and last seen.
- **Users**: add, rename or delete Headscale users (names are resolved to IDs for live Headscale API calls).
- **Nodes**: table with name, user, IP, status, last seen and routes. **Inspect** opens a node dialog to rename it, edit approved routes (subnet CIDRs, one per line; saving calls the Headscale route approval endpoint) or delete it.
- **+ Register node** mints a preauth key (1h/24h/7d/30d, reusable, ephemeral optional) and generates a ready `tailscale up --login-server ... --authkey ...` command. With a lab subnet, `--advertise-routes` is appended; approve the route later from the node dialog.
- **Refresh** reloads status, overview, nodes, users, local Tailscale status and policy.

### Policy (ACL)

**Policy** opens the HuJSON-preserving editor:

- Edit groups (name/members), tags (tag/owners) and access rules (action `accept`, source and destination lists, e.g. `group:personal` → `group:edge:*` or port-specific `100.64.0.4:53`).
- Changes are validated and written back via Headscale's policy endpoint while preserving comments/formatting as much as the API allows; active nodes receive policy updates.
- **Subnet rule helper** ensures a source group/rule can reach a subnet CIDR. Edge-node provisioning calls the same service automatically to add required API/DNS/lab ACL rules.

Policy basics: a destination of `group:personal:*` allows all ports to members of that group; `10.0.0.0/24:*` allows the subnet on all ports. If Tailscale clients query MagicDNS resolvers, allow UDP/TCP port 53 to the resolver addresses (for example `100.64.0.4:53` and `100.64.0.6:53`). Gateway tailscaled logs `Drop ... no rules matched` are a sign of a missing destination rule; gateway nftables is separate.

### Mesh setup wizard

Two deployment models are offered:

1. **Lab gateway (behind CGNAT)**: QuietGateway runs in the lab. Enter the lab subnet (default `172.16.128.0/24`) and click **Advertise subnet and approve**. The hub runs `tailscale set --advertise-routes=...`, waits for the node to report routes to Headscale and auto-approves them. Remote clients reach the lab subnet through the VPS/Headscale tunnel. The host running the hub needs Tailscale installed.
2. **VPS center (normal router)**: QuietGateway runs on the VPS; the lab only needs a client. Use **Register node / generate command**, include the lab subnet if desired, run the command on the lab device, then approve the advertised route in the node dialog.

The local Tailscale status line shows hostname, tailnet IPs, connection state and advertised routes.

## Firewall

Requires Linux and `nftables`. QuietGateway owns one dedicated table, `inet quietgateway`; it never edits other rules.

### Modes

- **Local (bootstrap/default)**: SSH and HTTP/HTTPS remain available; optional WireGuard UDP port is open if WireGuard is enabled. Trusted interfaces/networks stay allowed.
- **Private (VPN / Tailscale)**: HTTP/HTTPS are closed on untrusted interfaces, SSH opens only from port-knocked source addresses (1 hour allow window), and access is expected through trusted interfaces such as `tailscale0` and the LAN. WireGuard UDP is opened only when the WireGuard module is enabled; private mode does not require WireGuard. Switching to private mode starts a **5-minute confirmation window**: click **I confirm, lock it down** from the panel before the deadline or the firewall rolls back to local automatically. The timer is enforced across restarts.
- **Public (classic proxy)**: HTTP/HTTPS, SSH and optional WireGuard are open to untrusted interfaces.

At the top of the mode card, the access summary reports whether `tailscale0` is in the trusted interfaces and whether WireGuard UDP is open. Changing WireGuard's enabled state/listen port refreshes the active firewall ruleset automatically.

### Trusted networks, interfaces and NAT

**Trusted networks and NAT**:

- **Trusted networks (CIDR)**: accepted sources and NAT candidates (`172.16.128.0/24`, `100.64.0.0/10`, etc.).
- **Trusted interfaces**: comma-separated interfaces accepted wholesale for input + forward (for example `ens18, tailscale0`). A wrong list on a remote host can lock you out; keep console/provider recovery available.
- **NAT interface**: optional WAN interface (`ppp0`). Trusted network sources are masqueraded out that interface so LAN/tailnet clients can reach the internet through the gateway.

Saving allowances applies the persisted mode's ruleset immediately. The gateway host's own outbound connections are not restricted by the input policy.

### Port knocking

In private mode SSH is allowed only after sending the three UDP knock packets in order within the stage timeout (10 seconds between stages). The sequence is generated once and stored in `<data-dir>/secrets/knock-ports` (`0600`); the API never exposes the ports.

- On the gateway console: `sudo quietgateway firewall -action knock-ports --data-dir /var/lib/quietgateway`
- From another machine with the binary: `quietgateway knock --host <gateway-ip-or-name> --ports p1,p2,p3`
- Shell alternative shown by the CLI: `for p in p1 p2 p3; do nc -u -w1 <host> "$p"; sleep 0.3; done`
- Then open SSH within the 1-hour allow window. **Close SSH grants** flushes the allow sets immediately.
- CLI recovery: `sudo quietgateway firewall -action confirm --data-dir ...` confirms a pending private transition; `-action panic` deletes the managed table and resets to local mode (provider/console access still depends on your cloud firewall).

### Boot behavior

The persisted firewall state is reapplied at boot by the service (`RecoverOnBoot`). This is important if the panel manages your firewall; do not run a second firewall manager on the same table.

## WireGuard (optional)

Standalone WireGuard is optional when you already use Headscale/Tailscale. Keep it for devices that cannot run Tailscale, guest/legacy clients or as a fallback. Disabling WireGuard stops the interface and, via the firewall refresh, closes its UDP port.

The **WireGuard** page manages one kernel interface (default `quietgateway0`):

- **Server**: enabled toggle, interface name, listen port (random non-ephemeral range by default; validated against the kernel ephemeral range), tunnel subnet (default `10.253.0.0/24`), MTU, optional DNS, endpoint host used in client configs, and allowed networks peers may reach.
- **Peers**: **+ New Peer** allocates a tunnel IP, generates a one-time client key pair and shows a QR code plus downloadable `.conf`. The client private key is shown once and never stored. Peer actions include rotate key, enable/disable, delete; the table shows last handshake and transfer counters from the kernel.
- Server private key lives in `<data-dir>/secrets/wireguard-server.key` (`0600`), never returned by the API. The interface is restored on boot when enabled.

Peers cannot be created until the server config is valid and an endpoint host is set. For a VPS, open the WireGuard UDP port at the provider and keep the firewall's WireGuard UDP rule synced (automatic when enabled).

## WAN (PPPoE)

Requires Linux with `pppd`/`ppp` installed. The **WAN (PPPoE)** page manages a single PPPoE uplink:

- **Status**: connected/disconnected, assigned IP, uptime, whether a password is stored; **Connect**/**Disconnect** control the managed link.
- **PPPoE settings**: enabled toggle, Ethernet interface (discovered from the host; e.g. `ens19`), PPP interface (`ppp0`), username, password (write-only; leave blank to keep stored secret), MTU (default 1492), optional service name and default-route toggle.
- Saving with WAN enabled writes `/etc/ppp/peers/quietgateway-wan` (persist + LCP echo settings) and updates the managed block in `/etc/ppp/chap-secrets` while preserving unrelated entries. The password is stored only in `<data-dir>/secrets/pppoe-password` (`0600`), never in SQLite or the API.
- At startup, `AutoConnect` brings an enabled link back up. The packaged systemd unit uses `KillMode=process` so restarting/upgrading QuietGateway does not kill the running pppd session.
- **Disconnect** stops the managed peer; make sure you have console/other access if you manage the only uplink through the panel.

The firewall's NAT interface should match the WAN PPP interface (for example `ppp0`) with trusted LAN sources so LAN clients route through the gateway.

## Settings

**Settings** contains:

- **ACME and Cloudflare**: default ACME email, Let's Encrypt staging toggle, ACME DNS resolvers (one per line), Cloudflare API token (write-only; status shows environment/stored/none; clear stored token to fall back to environment).
- **System information**: version, data directory, Nginx management state, main/generated config paths, upstream TLS verification.
- **Edge Node Management SSH Key**: public key, copyable authorized_keys install command and rotate button.
- **Setup wizard**: reopen the first-run guide to review the deployment profile, admin access, mesh and firewall presets without deleting existing configuration.

Settings persist in SQLite except secrets which are stored as `0600` files under `<data-dir>/secrets`.

## Common workflows

### Publish a local app with HTTPS

1. **Settings**: save Cloudflare token + ACME email (or set env token).
2. **Certificates → + New Certificate**: add `app.example.com` (or `*.example.com` + `example.com`) and wait for Ready.
3. **Proxy Hosts → + New Proxy Host**: enter the domain, forward `http`, host `127.0.0.1` (or LAN IP), port of the app, pick the certificate, enable **Redirect HTTP to HTTPS**, save.
4. Check `https://app.example.com` and Nginx status in the top bar.

### Expose a CGNAT lab through a VPS edge node

1. Prepare a VPS and add the hub's management SSH public key.
2. Configure **Headscale** (`API URL`, `Login server`, API key) and create a Headscale user if desired.
3. **Edge Nodes** provision form: node name + VPS IP + SSH user + Headscale user → **Test connection** → **Deploy and save**.
4. Create/edit a proxy host, choose the edge node as target and forward to a reachable backend (tailnet, LAN route advertised by the gateway, or public IP). QuietGateway syncs it to the node automatically.
5. If the backend is on a CGNAT lab LAN, use **Headscale → Mesh setup wizard → Lab gateway** on the lab side to advertise the LAN subnet and auto-approve the route. Ensure ACLs allow the edge node/node group to reach that subnet (the provisioner adds routes it knows from the local mesh; adjust policy if your topology differs).

### Private mode with Tailscale/Headscale

1. **Firewall → Trusted interfaces** include `tailscale0` and your LAN interface (for example `ens18`); trusted networks include your LAN and `100.64.0.0/10`; NAT interface `ppp0` if the gateway provides LAN internet.
2. **Firewall → Private (VPN / Tailscale)**; confirm within 5 minutes from the panel (over Tailscale if doing this remotely).
3. Keep the knock sequence available for console/SSH recovery. If you only need WireGuard for non-Tailscale devices, enable **WireGuard**; its UDP rule appears automatically. Otherwise leave it off.

### Move a host from hub to edge node

Edit the proxy host, change **Edge node** to the target node, save. The hub removes it from local Nginx and pushes the desired state to the node. Move it back to **Local (hub)** to reverse. Deleting an edge node is blocked while hosts reference it.

## Behaviour and limits to know

- Nginx is external; QuietGateway does not ship Nginx and cannot manage a host without `nginx` installed at the configured paths.
- Firewall, WireGuard and WAN features are Linux-only; on other platforms their pages report unavailable.
- Edge node binary architecture must match the hub (`amd64` or `arm64`) because deploy uploads the running hub binary.
- Edge node API is bearer-token protected and should bind only to the tailnet IP; never expose `:8444` publicly.
- Dashboard history starts when the service starts collecting; it is retained for 7 days (one sample/minute, pruned hourly).
- Secrets are never returned by the API; storage format and permissions are described in the [installation guide](INSTALL.md#data-directory-layout).

For recovery, logs and troubleshooting, continue with [operations](OPERATIONS.md).
