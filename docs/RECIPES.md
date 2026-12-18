# Recipes and fleet maintenance (design draft)

This document describes the planned **Recipes** feature: shareable, versioned, single-file automation recipes that QuietGateway can preview and run on the hub, edge nodes or a group of nodes over its existing managed SSH access or the token-protected node agent.

The goal is an Ansible-like operational experience with the portability of an AI-style skill file, without running untrusted code silently on production hosts.

## Goals

- Track pending OS package updates, security updates and reboot requirements across the fleet.
- Provide a curated library of install, update, cleanup, backup and maintenance recipes.
- Let users run a recipe on one node or multiple nodes with parameters, timeouts, dry-run checks and stored output.
- Allow the community to contribute recipes through a reviewable file-based catalog on `quietgateway.com`.
- Keep every execution attributable, auditable and reversible when the underlying operation allows it.

## Non-goals

- A general configuration-management replacement for Ansible, Puppet or Salt.
- Silent automatic execution of arbitrary code downloaded from the internet.
- Storing SSH keys, passwords or API tokens inside recipes.

## Recipe format (draft)

A recipe is a single Markdown file with YAML front matter and three optional shell phases: `check`, `apply` and `verify`. The Markdown body is human documentation rendered in the panel and on the website.

```markdown
---
id: debian-security-upgrade
version: 1.0.0
title: Apply security updates on Debian/Ubuntu
category: updates
risk: elevated                    # read | safe | elevated | destructive
targets: [hub, edge]
os: [debian, ubuntu]
requires: [apt-get]
parameters:
  reboot:
    type: boolean
    default: false
    description: Reboot after a successful upgrade when required
timeout_seconds: 1800
reboot_required: false
---

## What it does

Refreshes package lists, installs security updates non-interactively and
reports whether a reboot is required.

```shell check
set -euo pipefail
apt-get -s upgrade >/dev/null
```

```shell apply
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get -y -o Dpkg::Options::="--force-confdef" \
  -o Dpkg::Options::="--force-confold" upgrade
```

```shell verify
set -euo pipefail
apt list --upgradable 2>/dev/null | tail -n +2
```
```

Manifest rules:

- `id`, `version`, `title`, `category`, `risk`, `targets` and `os` are required.
- `risk` must be one of `read`, `safe`, `elevated`, `destructive`.
- `check` must be read-only and must not modify the host.
- `apply` runs with `set -euo pipefail` and a configurable timeout.
- `verify` runs after `apply` and reports health or remaining work.
- Parameters are typed, validated and passed as quoted environment variables.
- A recipe must be idempotent where possible and print a concise summary.
- Secrets are referenced by name from the hub secret store, never embedded.

## Execution and transport

- **Hub host:** local executor with the same manifest, locking and logging.
- **Edge nodes:** preferred path is the existing `quietgateway node` agent; SSH executor is the fallback when the agent is unavailable.
- Each node has a per-node execution lock so two maintenance recipes cannot overlap.
- Output is streamed to the panel, bounded and stored with timestamps; secrets matching configured patterns are redacted.
- Every run records: recipe id/version/hash, node, actor, parameters (secret values redacted), start/end, exit code and summary.
- Dry-run/check mode is available before apply and is the default on first use of a community recipe.
- A recipe update or rollback uses the same verified artifact hash; scheduled maintenance is opt-in and disabled for `destructive` recipes.

## Safety model

- Recipes from the public catalog are **not trusted by default**. Official recipes are marked `verified`; community recipes require an explicit trust decision per recipe/hash.
- The website publishes a checksum for every recipe version; the panel verifies the hash before execution.
- `destructive` recipes require typed confirmation and show the exact target list.
- No arbitrary recipe can run on a schedule without an explicit operator opt-in.
- Recipe output is never written to logs with secrets; shell tracing is disabled by default.
- Dependency and shell checks (`shellcheck`, manifest schema validation, forbidden-pattern scan) run in CI on every catalog pull request.
- The hosting repository uses pull requests, CODEOWNERS review and versioned releases; recipes are immutable by version/id pair.

## Update tracking

A lightweight collector over the existing SSH/node path reports per node:

- pending updates and security-only updates (apt/dnf)
- last package refresh / last upgrade time
- reboot-required status and kernel version drift
- package manager errors and time since last successful check

These appear on the dashboard, in node details and in the 7-day history/alert stream. A one-click “apply updates” action selects a verified update recipe and runs it through the normal execution flow.

## Website catalog

`quietgateway.com/recipes` (generated from the repository `recipes/` directory):

- Search and filter by category, risk, OS, target type and verified status
- Recipe detail page with rendered documentation, manifest, version history, checksum and author
- Copyable install/run command and a direct import link into the panel
- “Submit a recipe” link to the repository pull-request template, contribution guide and validation workflow
- Machine-readable `recipe-index.json` consumed by the panel and website

## Delivery phases

1. **R0 — Update inventory:** package update/reboot collection, dashboard indicators and official update recipes.
2. **R1 — Recipe runner:** manifest parser, check/apply/verify executor, locks, logs, audit and dry-run UI.
3. **R2 — Catalog:** repository `recipes/`, CI validation, website catalog/detail pages and import into the panel.
4. **R3 — Scheduling and fleet policies:** opt-in maintenance windows, node groups, approval flow and rollback hints.
