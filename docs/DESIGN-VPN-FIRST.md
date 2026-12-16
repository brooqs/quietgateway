# VPN-first private gateway design (QuietGateway)

Status: draft, approved direction, not yet implemented.

## 1. Product identity

The product is renamed from `npm-go` to **QuietGateway**.

- Brand and domain: `quietgateway.com` (registered and owned; DNS runs on
  Cloudflare). `.io`, `.dev`, `.app`, `.net` remain unregistered at the time
  of writing.
- Binary: `quietgateway`.
- systemd service: `quietgateway.service`.
- Data directory: `/var/lib/quietgateway`.
- Configuration directory: `/etc/quietgateway`.
- Environment prefix: `QUIETGATEWAY_` (for example `QUIETGATEWAY_LISTEN`).

The rename must land **before** the VPS mode so packaging paths, env prefixes,
and recovery documentation do not have to be migrated twice. A migration note
(`npm-go` → `quietgateway`, data directory move, env prefix mapping) ships with
the first release under the new name.

## 2. Product thesis

Public exposure shrinks to a single WireGuard UDP port. The panel, Nginx,
certificates, and every managed internal service are reachable only through the
VPN. Three access modes describe every deployment:

| Mode | Panel | Nginx | Public surface |
|---|---|---|---|
| `local` (bootstrap/default) | loopback only | local interfaces as configured | none (SSH + optional local Nginx) |
| `vpn` (private gateway) | loopback + WireGuard interface IP | WireGuard interface IP only | one WireGuard UDP port |
| `public` | explicit opt-in | as configured | classic reverse proxy (never default) |

Typical flows:

1. **Homelab:** install, reach the panel over SSH tunnel or LAN, create peers,
   optionally switch to `vpn` mode.
2. **VPS:** `quietgateway setup --mode vps` configures WireGuard, the first
   admin peer, drops a client config in the invoking user's home, and enables
   bootstrap firewall rules. The admin connects over WireGuard, verifies the
   panel works, then applies **secure mode**, which closes everything except
   the WireGuard port (SSH additionally protected by port knocking).

## 3. VPS setup flow

`quietgateway setup --mode vps` (run as root, honors `SUDO_USER`):

Preconditions (checked, never silently fixed):

- Linux with kernel WireGuard support and `CAP_NET_ADMIN` (running as root).
- `nft` available and an `nftables`-compatible kernel.
- systemd present for timers/services.
- `wireguard-tools` recommended; the command errors with the exact `apt`
  command instead of installing silently.

Actions:

1. Generate the WireGuard server key pair; write the private key to
   `<data-dir>/secrets/wireguard-server.key` with mode `0600`. It never
   appears in API responses, logs, or SQLite.
2. Pick a random WireGuard listen port from a **non-ephemeral** range (see §5),
   verify it is free, and persist it.
3. Create the `quietgateway0` interface, address `10.253.0.1/24` by default,
   subnet configurable.
4. Create the first admin peer (client private key is generated on the server,
   shown once in the client config, and **never persisted**).
5. Write the client config to the invoking user's home directory
   (`~/quietgateway-admin.conf`, mode `0600`, owned by that user; fallback
   `/root`). Print the panel URL over the tunnel, for example
   `http://10.253.0.1:8090`.
6. Generate the initial administrator password, force rotation on first login
   (existing mandatory rotation flow), and deliver it the same way as the
   client config (terminal + root-owned file with mode `0600`).
7. Apply **bootstrap firewall** (see §6): loopback + established/related + the
   WireGuard UDP port + the detected SSH port. SSH stays reachable.
8. Enable and start the systemd service.

## 4. WireGuard module

New package `internal/wireguard`:

- `Backend` interface with a real implementation (`wgctrl-go` for kernel
  WireGuard, netlink via the same library) and a fake implementation for tests.
  No `wg`/`ip` shell-outs with user-controlled arguments; fixed-argument exec
  only where unavoidable, validated and quoted.
- Linux-only at first. On non-Linux platforms the API returns a clear
  "unsupported platform" error and the UI hides the section.
- Interface name defaults to `quietgateway0` and never touches an existing
  `wg0` or other pre-existing interfaces.
- All interface mutations go through the same mutation lock family used for
  proxy hosts and Nginx reloads (`mutationMu`), plus validation and rollback.

SQLite schema (forward-only migration):

- `wireguard_config`: singleton row — enabled, interface name, listen port,
  subnet, MTU, DNS, endpoint host, allowed networks, mode (`local`/`vpn`/
  `public`), SSH knock settings reference.
- `wireguard_peers`: name, note, assigned tunnel IP, public key, enabled,
  created/updated timestamps, last handshake, transfer counters (read from the
  backend, not written by peers).

Peer lifecycle:

- Create: allocate the next free tunnel IP, generate the client key pair in
  memory, render the client config (and QR) once, store only the public key.
- Disable/enable: toggle the peer in the runtime configuration.
- Revoke/delete: remove the peer and free the IP for reuse.
- Config re-download: only the public parts; the private key is not recoverable
  after creation. A "rotate peer" action creates a fresh key pair and shows the
  config once.
- Status: last handshake age and transfer counters from `wg show dump`
  (via `wgctrl`), surfaced in the peer list.

Non-goals for the first release (explicit):

- No full-tunnel / NAT / internet egress for peers. `AllowedIPs` on the server
  side is limited to the tunnel subnet plus explicitly configured internal
  networks; `Forward` stays `drop` by default.
- No site-to-site tunnels, no relay modes, no non-WireGuard protocols.

## 5. Port selection

- Read `/proc/sys/net/ipv4/ip_local_port_range` (commonly `32768–60999`).
- Pick the WireGuard UDP port **outside** that range; default candidate band
  `20000–29999`, with the effective ephemeral range subtracted at runtime.
- Verify availability with a UDP bind test before applying.
- Changing the port updates the runtime interface, firewall rules, and the
  endpoint shown in new peer configs. Existing client configs must be
  re-downloaded; the UI states this explicitly.
- Randomization reduces scanner noise; it is not a security control. WireGuard
  silently drops unauthenticated packets regardless of the port.

## 6. Firewall

Managed with a dedicated `inet quietgateway` nftables table so the tool never
edits rules it does not own:

- `input` chain, policy `drop` (never `reject` — unauthenticated probes get no
  response):
  - `iifname "lo"` accept
  - `ct state established,related` accept
  - WireGuard UDP port accept
  - bootstrap mode only: detected SSH port accept (detected from `sshd_config`
    `Port`/`ListenAddress`; if undetectable, ask the user)
  - `vpn`/secure mode: SSH accepted only for source IPs in the knock-derived
    allow set (§7)
  - IPv6 mirrors IPv4 via the `inet` family with separate sets
- `forward` chain, policy `drop`.
- Rules are applied atomically with `nft -f` against a full candidate ruleset;
  on error the previous ruleset is restored. The previous ruleset is captured
  before every change.
- The tool detects a foreign `quietgateway` table or conflicting Docker
  iptables interference and reports it instead of fighting it.
- Provider-level firewalls (cloud security groups, Hetzner/AWS/GCP firewalls)
  are outside the tool's reach; the documentation calls this out explicitly.

### Secure mode transition

1. Require at least one peer handshake within the last N minutes (`wg show`).
2. Apply the secure ruleset; established SSH sessions survive
   (`ct state established`), new SSH connections require a knock.
3. Start a **rollback timer** (systemd timer, default 5 minutes). If the admin
   does not confirm from the panel over the VPN, the bootstrap ruleset is
   restored automatically.
4. Confirmation persists secure mode; the timer is removed.
5. `quietgateway firewall panic` (CLI, provider console recovery): deletes the
   `quietgateway` table, restores bootstrap rules, reopens the detected SSH
   port, and leaves the panel on loopback.

## 7. SSH port knocking

Implemented entirely in-kernel with nftables dynamic sets. No extra daemon,
no `knockd` dependency.

Sets (with per-set `timeout`):

- `knock_stage1`, `knock_stage2`: IPv4 and IPv6 variants, `timeout 10s`.
- `ssh_allow`: IPv4 and IPv6 variants, default `timeout 1h` (configurable).

Input-chain rules (three randomly chosen UDP knock ports `P1`, `P2`, `P3`):

```text
udp dport P1                                     add @knock_stage1 { ip saddr timeout 10s }
udp dport P2 ip saddr @knock_stage1              add @knock_stage2 { ip saddr timeout 10s } ; delete @knock_stage1
udp dport P3 ip saddr @knock_stage2              add @ssh_allow { ip saddr timeout 1h }    ; delete @knock_stage2
tcp dport <ssh-port> ip saddr @ssh_allow         accept
```

Notes:

- Out-of-sequence packets match nothing and are silently dropped by the
  default policy; no oracle responses.
- `limit rate` guards the knock ports against flooding.
- Knock ports are randomized at setup from the non-ephemeral band (§5),
  stored in `<data-dir>/secrets/knock-ports` with mode `0600`, never exposed
  through the API, and regenerable from the CLI.
- `quietgateway knock --host <vps-ip>` sends the UDP sequence so users do not
  need `nc`/`hping3`.
- Expiry of `ssh_allow` closes SSH automatically; `quietgateway firewall
  close-ssh` flushes the allow set immediately.
- Dynamic sets are emptied on reboot — a re-knock is required after a restart.
  This is intentional.
- Port knocking reduces automated-scanner visibility; it is **not**
  authentication. SSH key-only login and disabling password authentication are
  strongly recommended and documented; a warning is shown when password auth
  is detected as enabled.

## 8. Admin access and recovery

- Panel listener follows the access mode: `local` → `127.0.0.1:8090`;
  `vpn` → loopback + WireGuard interface IP; `public` → explicit opt-in.
- The panel can never be published as a proxy host in `vpn`/`local` mode
  (a guard rejects proxy hosts whose upstream resolves to the panel listener).
- CLI recovery commands usable from a provider console (VNC/serial):
  - `quietgateway firewall status|bootstrap|secure|close-ssh|panic`
  - `quietgateway wg status|peer add --name rescue --home /home/ubuntu`
  - `quietgateway admin-access local|vpn|public`
  - `quietgateway reset-password` (existing flow, unchanged)
- If the WireGuard interface fails to come up within 60 seconds after boot
  while secure mode is active, the service logs a loud warning and (opt-in
  flag, default on) falls back to bootstrap firewall rules for that boot.

## 9. Nginx integration

- A global `listen address` setting (derived from the access mode) feeds the
  Nginx renderer: in `vpn` mode proxy hosts listen on the WireGuard interface
  IP, never `0.0.0.0`/`[::]`.
- ACME keeps using DNS-01 (Cloudflare), which does not require public 80/443.
  HTTP-01 is unavailable in `vpn` mode and the UI says so.
- TLS termination stays on Nginx; clients resolve `immich.domain.com` to an
  internal IP via split DNS, local DNS records, or a resolver in the tunnel.
  The peer config's optional `DNS =` field supports pointing peers at an
  internal resolver.

## 10. API and UI

API (all behind the existing admin auth, CSRF/Origin checks, and mutation
locks):

- `GET/PUT /api/wireguard/config`
- `POST /api/wireguard/up`, `POST /api/wireguard/down`
- `GET /api/wireguard/peers`, `POST /api/wireguard/peers`
- `GET/PUT/DELETE /api/wireguard/peers/{id}`
- `POST /api/wireguard/peers/{id}/config` (one-time client config render)
- `GET /api/wireguard/status`
- `GET/POST /api/firewall/mode` (bootstrap/secure transitions, rollback timer
  status)
- `POST /api/firewall/secure/confirm`

UI:

- New **WireGuard** tab: server settings, peer list (name, IP, enabled, last
  handshake, transfer), add/rotate/revoke, one-time config + QR modal.
- New **Firewall / Access mode** section: current mode, knock configuration
  status (never the ports themselves), secure-mode transition with rollback
  countdown, and recovery instructions.
- Non-Linux platforms show a clear "unsupported platform" state instead of
  dead controls.

## 11. Packaging

- Debian `Recommends`: `wireguard-tools`, `nftables`, `iproute2` (already the
  model for `nginx`/`ca-certificates`); no silent installs in postinst.
- `setup --mode vps` checks dependencies and prints exact commands when
  missing.
- systemd unit renamed to `quietgateway.service` as part of the rename; a
  migration note covers `npm-go.service` removal and data directory move.
- Documentation: VPS quickstart (per major providers), recovery guide,
  provider security-group caveat, CGNAT caveat (WireGuard needs an inbound
  forwarded UDP port; CGNAT requires a relay or VPS front).

## 12. Testing

- `internal/wireguard`: fake backend covers peer allocation, config rendering,
  enable/disable/revoke, and status parsing without touching the host.
- `internal/firewall`: ruleset renderer is pure and unit-tested; `nft`
  invocation is behind an interface. Real `nft` tests are build-tagged
  (`//go:build integration`) and run inside a network namespace/container —
  `go test ./...` must never touch the host firewall.
- Knock ruleset: golden-file tests for the generated nftables rules.
- Secure-mode transition: rollback timer logic unit-tested with an injected
  clock.
- E2E (manual/CI container): setup → connect → knock → SSH → secure mode →
  rollback path.

## 13. Milestones

1. **M1 — Rename:** `npm-go` → QuietGateway (binary, service, paths, env
   prefix, docs, repo). Release under the new name first.
2. **M2 — WireGuard core:** backend interface, server config, peer CRUD,
   one-time client config/QR, handshake status, Linux runtime, tests.
3. **M3 — Firewall and modes:** nftables table, bootstrap/secure modes,
   rollback timer, port knocking, recovery CLI. (Core shipped; LAN
   allowances and NAT groundwork included.)
4. **M4 — VPS setup:** `setup --mode vps`, packaging, quickstart/recovery
   documentation, i18n keys.
5. **M5 — Later (explicit non-goals for now):** full-tunnel/NAT with explicit
   consent flow, site-to-site, provider API integration for security groups.

## 14. Gateway-host and WAN-uplink backlog

Field findings from the first real deployment (a multi-role LAN gateway
running Pi-hole DNS, Tailscale, nginx, and a PPPoE uplink on `ppp0`) shaped
these follow-ups:

- **Allowed sources/interfaces (shipped):** trusted CIDRs and interfaces
  (`ens18` LAN, `tailscale0` mesh) are accepted wholesale in input and
  forward chains; the WAN uplink stays untrusted.
- **NAT masquerade (shipped):** optional postrouting masquerade for the
  allowed sources through the WAN interface (`nat_interface` in state).
- **PPPoE WAN uplink management (planned):** configure the provider session
  from the panel — username/password stored under `secrets/`, peers config
  generation for `pppd` + `rp-pppoe.so`, MTU 1492, connect/disconnect and
  status (assigned address, uptime), ISP DNS handling (ignore or forward to
  the local resolver), and default-route ownership. The ISP password never
  appears in the API or SQLite.
- **NAT coexistence:** hosts may already masquerade through legacy
  iptables; the nft masquerade is additive and must be documented as such
  during migration from manual gateway setups.
- **Gateway rollout rule:** on multi-role hosts, the firewall must be
  applied only after the trusted interfaces and DNS ports (53 udp/tcp for
  Pi-hole) are covered; otherwise the strict input policy breaks LAN
  services.

