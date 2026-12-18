# QuietGateway documentation

This directory is the documentation hub for QuietGateway. Start with the installation guide, then use the user guide while operating the panel.

| Guide | What it covers |
|---|---|
| [Installation](INSTALL.md) | Requirements, Debian packages, systemd, environment variables, first login, data layout, backups, upgrades and CLI commands |
| [User guide](USER-GUIDE.md) | Every panel section: dashboard, proxy hosts, certificates, access lists, edge nodes, Headscale, firewall, WireGuard, PPPoE WAN, settings and common workflows |
| [Operations](OPERATIONS.md) | Day-2 operations, logs, backup/restore, recovery, troubleshooting and API overview |
| [Architecture](ARCHITECTURE.md) | Components, data model, configuration generation and security design |
| [Recipes design](RECIPES.md) | Planned shareable fleet maintenance recipes and community catalog |
| [Roadmap](ROADMAP.md) | Completed milestones, planned Proxmox/Docker work and community recipes |
| [VPN-first design](DESIGN-VPN-FIRST.md) | Original background design for the private-gateway features |

## Quick links

- Project website: <https://quietgateway.com/>
- Releases and Debian packages: <https://github.com/brooqs/quietgateway/releases>
- Source repository: <https://github.com/brooqs/quietgateway>
- Main [README](../README.md): feature overview, configuration reference and security model

## Contributing to the docs

Documentation lives next to the code in this directory and is served from the website or GitHub. When a panel label or workflow changes, update the matching guide and keep the Turkish website translations in `docs/site.js` synchronized.
