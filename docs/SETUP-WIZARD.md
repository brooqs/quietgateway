# First-run setup wizard

People setting up a homelab behind CGNAT often get stuck on the Headscale/Tailscale part, TLS/domains and firewall safety. This document describes the first-run **Setup Wizard** for QuietGateway that asks where the product will run, detects the host environment, and prepares profile-specific network, TLS, mesh and firewall presets.

The wizard is opt-in and preview-first: no external port, firewall mode or mesh change is applied without a clear review screen and confirmation.

> **Implementation status:** the W0–W3 MVP is implemented — profile/admin/mesh questions, read-only preflight, preview plan, Headscale connection, lab-subnet advertise/approve, ACME/Cloudflare settings, firewall allowances/mode with admin-lockout guards, per-section results, idempotent re-run and Settings re-open. Guided new-Headscale VPS automation (W4), the ACL starter checklist and in-wizard node registration/key minting remain planned; use the Headscale page for those today.

## Goals

- Get a new hub to a working proxy + admin path in a few guided steps.
- Detect the host's network role (CGNAT lab, VPS with public IP, LAN with port-forward) and suggest the right profile.
- Make Headscale/Tailscale onboarding approachable: connect an existing Headscale, prepare a mesh, and generate ready-to-run client join commands.
- Apply safe firewall/allowance presets based on the deployment profile without locking the administrator out.
- Remain resumable, idempotent and re-runnable from Settings.

## Non-goals

- Silently changing the panel listen address or restarting the service without an explicit confirmation/restart step.
- Turning a public VPS into an open proxy by default.
- Replacing the Headscale API or policy editor; the wizard only prepares and connects them.
- Storing SSH passwords, API tokens or private keys in wizard state.

## Deployment profiles

The first question is **where QuietGateway will run**:

| Profile | Typical setup | Suggested defaults |
|---|---|---|
| **Lab gateway behind CGNAT** | QuietGateway runs on the homelab server. No inbound ports are possible from the ISP. | Admin via LAN or tailnet, Tailscale/Headscale mesh, optional lab subnet advertisement, local bridge firewall with `tailscale0`/LAN trusted and WAN untrusted |
| **VPS hub / public gateway** | QuietGateway runs on a VPS with a public IPv4 and a domain. | Nginx + TLS (Let's Encrypt Cloudflare DNS-01 or custom cert), public/private firewall choice, optional Headscale control plane or edge-node use |
| **LAN gateway with public IP/port-forward** | QuietGateway runs on a home/public LAN host with router port forwarding. | Nginx + TLS, admin on LAN only, firewall local/public or private + port knocking, optional WireGuard for remote access |
| **Existing tailnet member** | QuietGateway runs on a host already connected to Headscale/Tailscale. | Keep existing mesh, bind admin access to loopback or tailnet, add trusted `tailscale0` |
| **Advanced / manual** | Skip presets and configure sections manually. | Wizard only stores the chosen profile and opens the normal pages |

A second question covers **how the administrator reaches the panel**:

- LAN/private network only
- Tailnet only (recommended for lab behind CGNAT)
- Public HTTPS domain (reverse proxy with a certificate)
- Loopback/SSH tunnel only

A third question covers **networking/remote access**:

- Use an existing Headscale/Tailscale tailnet
- Create a new Headscale setup (guided VPS flow, see phases below)
- Standalone WireGuard only (optional, no Headscale)
- No mesh/remote access yet

Each combination produces a review card with the concrete changes it will prepare.

## Detection / preflight

`GET /api/setup/preflight` (authenticated, read-only) returns a sanitized snapshot:

- Hostname, OS, kernel, architecture and whether it is a container or VM
- Interfaces and IPv4/IPv6 addresses (excluding loopback), default route and WAN interface
- Whether the default route address is private/CGNAT or a public address
- Whether the panel listener is loopback-only or reachable on a shared interface
- Nginx installed/present at configured paths and whether the main config includes the managed directory
- `nft`, `pppd`, kernel WireGuard, Tailscale CLI/daemon state, DERP/control connectivity summary
- Existing settings: Headscale connection configured/connected, WireGuard enabled, firewall mode and trusted interfaces
- Listening ports relevant to the wizard (`80`, `443`, `8090`, `8444`)

No preflight response contains secrets or raw SSH credentials. Sensitive values supplied during the wizard stay in memory until applied and are written only to their `0600` secret files.

## Wizard steps

1. **Welcome** — quick explanation and a checklist of what the wizard can configure. Existing installations can skip to the relevant step.
2. **Deployment profile** — choose where it runs, how the admin reaches it and the mesh plan.
3. **Environment check** — show detected interfaces, WAN/CGNAT state, missing dependencies and warnings (for example: Nginx not found, firewall would drop the current admin path, Tailscale not installed).
4. **Admin access & TLS** — prepare the chosen admin path:
   - loopback/LAN/tailnet listener guidance and panel reverse-proxy snippet or certificate plan
   - domain/ACME email/Cloudflare token or custom certificate instructions
   - the wizard previews the resulting `QUIETGATEWAY_LISTEN`/`QUIETGATEWAY_SECURE_COOKIE`/trusted-proxy values; changes to the service environment show the exact restart command instead of restarting unattended
5. **Mesh / Headscale** — choose or connect a control plane:
   - **Connect existing Headscale**: API URL, login server, API key; test connection and save to the Headscale page
   - **Tailnet-only / existing Tailscale**: detect local Tailscale state and show the exact `tailscale up --login-server ... --authkey ... --hostname ... --accept-routes` command for clients
   - **Lab subnet advertisement**: prepare the `advertise-routes` value and route-approval step for the local lab CIDR
   - **New Headscale on a VPS** (guided/automated, later phase): collect VPS SSH target and domain, preflight, then install/configure Headscale and wire the API connection; see Delivery phases
   - **Standalone WireGuard**: carry the server settings into the WireGuard page; explain that the firewall UDP rule only exists while it is enabled
6. **Firewall & safety** — choose a starting posture and preview the trusted interfaces/networks/NAT and any knock behavior:
   - **Local (default)** for initial setup without dropping management access
   - **Private (Tailscale/VPN)** with a warning that the 5-minute confirmation is required; the wizard includes a “keep this device reachable” check
   - **Public** only after explicit confirmation
   - Pre-fill trusted LAN/tailnet interfaces from detection while always excluding WAN/uplink interfaces; never auto-open WAN management ports
7. **Review & apply** — show a diff-like summary grouped by section (proxy/Nginx, TLS, Headscale, firewall, WAN), with warnings and a checklist. Apply step-by-step through existing APIs/services so every change is validated and rolled back consistently. A failure on one section does not hide what succeeded; each result is reported with a link to the page.

After completion the wizard records `setup_wizard` state in `settings` (profile, completed steps, completed time, skipped steps) and shows a compact “Setup complete” checklist on the dashboard until dismissed. **Settings → Setup wizard** reopens it safely; existing values can be reviewed or skipped.

## Headscale onboarding

Headscale is the part users struggle with most, so the wizard should support two levels:

### Connect an existing Headscale (MVP)

- Test API URL (`http://<headscale-host>:<port>`) and login server (`https://...`) with the API key.
- Save the key as `secrets/headscale-api-key` (`0600`), never return it.
- Offer a default ACL starter: create/verify `group:personal`, `group:edge`, and an accept rule for tailnet DNS (`100.64.0.4:53`, `100.64.0.6:53`) and lab routes if those addresses are detected/configured.
- Offer “Register a node” directly, minting a preauth key and copying the client `tailscale up` command.
- If the host runs QuietGateway in a CGNAT lab, detect local Tailscale and offer to advertise the lab subnet (same flow as the Headscale mesh wizard) with a clear explanation of route approval.

### New Headscale on a VPS (guided automation, later phase)

A dedicated guided flow for users who do not have Headscale yet:

1. Ask for VPS SSH access (managed Ed25519 key first, password optional fallback) and control-plane domain (`headscale.example.com` or login server URL).
2. Preflight SSH/architecture, domain DNS and ports `80/443` (and the DERP/control port if used).
3. Install Headscale on the VPS (package or version-pinned binary + systemd), write a minimal config with generated keys, configure TLS reverse proxy for the login server/API and start the service.
4. Create the initial user and API key on the VPS, provision the hub-to-Headscale tailnet API path if needed (for example a private bridge from the hub tailnet to the Headscale API), and fill the Headscale settings automatically.
5. Run the same verification as the edge-node provisioning flow: API reachable, login server certificate valid, preauth key mintable, and a generated test join command.
6. Show a rollback/uninstall note and all generated paths/docs so the operator can run Headscale manually afterwards.

This flow is intentionally separate from the core wizard so the MVP can ship profile-specific local config without requiring a VPS.

## API and storage outline

- `GET /api/setup/state` — profile, completed/skipped steps, last updated; safe for the panel.
- `GET /api/setup/preflight` — read-only host/network/service detection.
- `POST /api/setup/plan` — takes chosen profile/options, returns a preview of intended actions and warnings without side effects.
- `POST /api/setup/apply` — applies selected steps using the same validated services used by the normal pages (settings, Headscale config, firewall allowances/mode, WireGuard config, cert issuance); returns per-step results.
- `POST /api/setup/complete` / `POST /api/setup/reset` — mark completion or reopen the wizard; does not delete existing configuration.
- State lives in the `settings` table under `setup_wizard` as non-secret JSON. Secrets use the existing `secrets/` files (`0600`); no secret is included in logs or API responses.
- All endpoints require the authenticated administrator with a changed password and use the usual CSRF/Origin checks.

## Safety rules

- Prefer non-destructive steps first: detect, preview, then apply one section at a time.
- Never change the panel listener in a way that removes the current admin path without warning and showing the restart command/Tailscale/LAN alternative.
- Never put WAN/uplink interfaces in trusted interfaces automatically; never enable public mode or open 80/443/SSH/WireGuard without explicit confirmation.
- Private mode keeps the existing 5-minute confirm/rollback timer; if the user is not on a trusted path, the wizard warns before applying.
- Nginx changes use the existing staged validation and rollback; certificate issuance uses the existing ACME flow and validates domain coverage.
- Applying twice is safe: already-desired state is reported as “unchanged”; existing credentials require re-entry only when the user chooses to replace them.

## Delivery phases

1. **W0 — Detection & profile plan:** preflight endpoint/UI, profile questions, review/summary screen, settings state.
2. **W1 — Proxy/TLS/admin setup:** guided first proxy host, ACME/custom cert step, panel access/TLS guidance, settings confirmation.
3. **W2 — Tailscale/Headscale connect & lab mesh:** connect existing Headscale, register node, advertise/approve lab subnet, default ACL starter.
4. **W3 — Firewall/WireGuard presets:** trusted interfaces/networks/NAT preview, private-mode confirmation, optional WireGuard setup.
5. **W4 — Guided Headscale on VPS:** SSH preflight/install/configure/TLS/API-key automation and rollback notes.

## Test checklist

- Fresh install with no Headscale/Tailscale: wizard completes profile plan and cannot lock out the admin.
- CGNAT profile: detects private WAN, suggests tailnet admin, excludes WAN from trusted interfaces.
- VPS profile: recommends HTTPS/ACME, warns if 80/443 are closed or Nginx is missing.
- Private firewall mode: cannot skip the confirmation window; automatic rollback still works.
- Existing Headscale: bad API key/URL returns clear errors and does not save a partial config.
- Re-running setup on a configured hub is idempotent and reports unchanged sections.
