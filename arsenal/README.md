# EMVI Arsenal — C2 adapters & redirector

Authorized red-team engagements only.

This directory holds offensive tooling **ported from the
[artex-arsenal-kit](https://github.com/JoasASantos/artex-arsenal-kit) (MIT)** and
wired natively into EMVI. Only the parts listed below were taken; the kit's
skills, custom tools and env/stealth profiles were **not** imported (EMVI already
has its own stealth/noise controls: `EMVI_NOISE_PROFILE`, `EMVI_TARGET_USER_AGENT`,
`task_user_agents`).

What was integrated, and where it lives:

| Piece | Where |
| --- | --- |
| 12 MCP server presets (RE servers, Burp, Metasploit, C2, redirector…) — seeded **disabled** | `db/arsenal_data/mcp_presets.json` → `db.seedArsenalMCPPresets` |
| 6 hardening intercept rules (third-party-code / git-clone / pkg-install / pipe-to-shell → **ask**; server-key/DSN → **deny**; decoy-exec → **ask**) | `db/arsenal_data/intercept_rules.json` → `db.seedArsenalHardeningRules` |
| C2 adapter framework + MCP server (Sliver, AdaptixC2, Cobalt Strike, generic HTTP) | `arsenal/c2/` |
| Redirector / reverse tunnel (execution hop) | `arsenal/redirector/` |

The presets and rules are **built-in seeds**: they appear on the next start, are
idempotent, gated by their own `settings` flags, and are never resurrected after
an operator disables/deletes them. No agent tool can read or edit the MCP or
intercept tables, so an agent cannot enable C2 or lower a tripwire on its own.

> Attribution: MIT License, Copyright (c) 2026 Joas A Santos. `ARTEX_*` env names
> and `/opt/artex-c2` paths were renamed to `EMVI_*` / `/opt/emvi-arsenal/c2` for
> this fork; the regexes and adapter logic are otherwise unchanged.

---

## 1. C2 adapters (`arsenal/c2/`)

A dependency-free (stdlib-only) adapter layer + MCP stdio server exposing
`c2_status`, `c2_sessions`, `c2_listeners`, `c2_execute`, `c2_upload`,
`c2_download`, `c2_generate`, `c2_kill`. Every call is validated for control
characters (no shell on the endpoint adapters) and appended to an audit JSONL
ledger with secret-looking fields masked.

### How it runs in EMVI

With `EMVI_SANDBOX=required` (the hardened default), **stdio MCP servers never run
on the panel** — they run task-scoped in a dedicated container chosen by an
administrator *MCP runtime profile* on the runner (see
[`docs/MCP-CONTAINERS.md`](../docs/MCP-CONTAINERS.md)). So C2 is wired exactly
like the optional `rea` example:

1. **Build the MCP image** (on the runner's Docker engine):
   ```sh
   docker build -f Dockerfile.mcp-c2 -t emvi-mcp-c2:local .
   ```
   It contains `emvi-mcp-bridge`, python3, `arsenal/c2/` at `/opt/emvi-arsenal/c2`,
   and a non-secret default `c2-config.json`.

2. **Add the runtime profile** to the runner's `EMVI_MCP_PROFILES_FILE` (see
   [`arsenal/mcp-profiles.example.json`](mcp-profiles.example.json) for the
   `c2-adapters` entry), install it read-only outside all task workspaces, and
   recreate the runner.

3. **Enable the preset**: in the MCP management page enable the seeded
   `c2-adapters` server and grant it to the agent(s) via MCP visibility. (Under
   the sandbox the DB command/args are ignored; the same-name runner profile is
   authoritative.)

### Teamserver config & secrets — important EMVI boundary

The C2 adapters need your teamserver base URLs / tokens. **EMVI's MCP profile env
forbids credential-style and `EMVI_*` names** (`*_KEY`, `*_TOKEN`, `*_PASSWORD`,
`*_SECRET`, anything starting `EMVI_`), on purpose — see
`docs/MCP-CONTAINERS.md` ("Do not use this profile mechanism to supply server
secrets"). So you **cannot** pass `ADAPTIX_API_TOKEN` et al. through the profile.

Supply teamserver settings instead by building a **private image variant** of
`emvi-mcp-c2` that bakes your real `c2-config.json` (or derive one and mount a
read-only config), keeping that image and config out of this repo. Edit
`arsenal/c2/c2-config.example.json` for the shape. Lab-only knobs (`verify_tls:
false`, `allow_private`) are clearly marked.

The adapters are also a plain CLI for manual use:
```sh
py -3 arsenal/c2/c2_adapter.py --c2 sliver status
```

## 2. Redirector (`arsenal/redirector/`)

An execution/traffic hop: EMVI talks to the redirector over an **HTTP MCP**
endpoint, the redirector runs the command/request from a host near the target,
and the target sees the redirector's IP. It enforces its **own**
`scope_domains`/`scope_cidrs`, an `allowed_commands` allowlist, `allow_shell`
toggle, fail-closed bearer auth and audit logging — it does not replace EMVI's
target gate/approval policy.

Because it's **HTTP** (platform-owned transport), the redirector runs as a normal
external service the operator hosts — no EMVI image change:

1. Copy `arsenal/redirector/` to the redirector host, edit
   `config.example.json` (scope, allowed commands, `token_env`), export
   `REDIRECTOR_TOKEN`, run `python3 agent.py --config redirector-config.json`
   (listens on `:8790`). For a no-inbound-port host, use reverse mode with
   `relay.py` next to EMVI (`:8791`).
2. Enable the seeded `redirector` (direct) or `redirector-relay` (reverse) MCP
   preset and replace the `Authorization: Bearer REPLACE_ME` header with your
   token. EMVI stores that header sealed. The preset points at
   `host.docker.internal:8790/8791` by default; change it to the reachable
   address.
3. Agents then call `redirector_exec`, `redirector_http`, `redirector_tcp`,
   `redirector_dns`, `redirector_status`.

## 3. Other presets

`neurosploit`, `rea`, `ida-pro-mcp`, `ghidra-mcp`, `radare2-mcp`,
`binaryninja-mcp`, `frida-mcp`, `metasploit-mcp`, `burp-mcp` are seeded **disabled**
as convenience templates. Each needs its own server installed and (for the stdio
ones) a runner MCP runtime profile, just like C2. `burp-mcp` is SSE/HTTP and only
needs Burp's MCP extension reachable at the preset URL.

## Safety

- Confirm written authorization for every framework, listener, implant, target
  host and action. Never expose teamservers directly; front them with the
  redirector, TLS and access controls.
- Keep EMVI scope/constraints tight; the redirector's own scope is a second
  fence, not a substitute.
- Destructive/persistent actions require explicit operator approval; keep the C2
  and redirector audit ledgers as the cleanup record.
