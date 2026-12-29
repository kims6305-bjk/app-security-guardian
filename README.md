# app-security-guardian

![app-security-guardian](docs/images/cover.png)

**English** · [한국어](README.ko.md)

> **New in v0.6 — [`mcp` mode](#mcp-mode-v06):** read-only exposure check for an MCP server you run locally — unauthenticated tool list, write/exec tools reachable without credentials, and hidden instructions planted in tool descriptions (tool poisoning). All versions: [CHANGELOG](CHANGELOG.md).

> **TL;DR** — What: a local-only, defensive security checker that runs Semgrep, gitleaks, osv-scanner and nuclei against a web app you own (plus a read-only check of your own MCP server) and merges the results into one JSON report.
> For: small teams and solo builders who ship web apps without a security review, used directly or as an agent skill (Claude Code, Codex CLI, Hermes Agent, OpenClaw).
> Bottom line: guardrails are enforced in code (loopback-only targets, `--authorized` required, redacted secrets, a missing tool means PARTIAL rather than clean) and the current gate passes 49 tests with 43/43 mutants killed; findings are candidates for a human, not a penetration test.

A defensive, **local-only** security checker for web apps **you own**.
It doesn't reinvent rules: it runs proven open-source scanners in sequence and merges everything into one JSON report. Your source code never leaves the machine.

![app-security-guardian overview](docs/infographic-en.png)

## How it works at a glance

<img src="docs/tour-en/tour.gif" alt="Guardian: check your own web app — Checks a web app you built, on your own computer, and lists what to fix" width="960">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/tour-en/map-dark.png">
  <img src="docs/tour-en/map-light.png" alt="Guardian: check your own web app — Checks a web app you built, on your own computer, and lists what to fix">
</picture>

## Why

Small teams and solo builders ship web apps without a security review. Commercial scanners are expensive, and "AI pentest agents" that autonomously attack targets are risky to run and legally heavy. Guardian sits in between: one command per angle, safe defaults enforced in code, and results a human can review.

## Modes

| Mode | What it checks | Engine |
|---|---|---|
| `scan` (white-box) | Risky code patterns in 20+ languages with the default rule packs (JS/TS, Python, Java, Go, Ruby, PHP, Terraform…), secrets in the working tree **and git history**, known-vulnerable dependencies, built-in Python AST checks, own rules for CORS `*` / servers listening on all interfaces / Docker ports published on all interfaces (secrets found in test files are kept but downgraded to low) | Semgrep, gitleaks, osv-scanner |
| `blackbox` | Security headers (CSP, framing, nosniff), cookie flags, path traversal (`/../`), CORS wildcard, **unclaimed first-run admin setup** (status endpoint says no admin yet — anyone who reaches the port first becomes admin; GET only), **listen address reachable from other machines** (`lsof`, no network traffic) | Python stdlib (8 GETs) + lsof |
| `attack` | Active known-signature probes: exposed `.git/config`, `.env`, known-vulnerability templates | nuclei (no OAST, no dos/fuzz/intrusive) |
| `mcp` | A local MCP server (Streamable HTTP): tool list served **without credentials**, **write/exec-type tools** (by name or `destructiveHint`/`readOnlyHint` annotations), **tool poisoning** (hidden-instruction phrases in descriptions, titles or schemas, English + Korean), listen address | Python stdlib (`initialize` + `tools/list` only) + lsof |

## Guardrails (enforced in code, not just documented)

- Targets must be **`http://127.0.0.1:PORT/`** — remote hosts, https and `localhost` aliases are refused (exit 2)
- Every mode requires `--authorized`; without it **zero** files are read and **zero** requests are sent
- Semgrep runs with `--metrics=off` on **local rule files only**; osv-scanner uses an offline DB; nuclei runs with `-ni` (no external interaction server) and `-dr` (never follows redirects off the loopback target)
- On macOS, nuclei also runs inside `sandbox-exec`: the OS blocks every connection except the target port. Elsewhere only the flags above apply, and the report says `network_jail: false`
- `attack` counts failed requests; if more than 5% fail, or the app does not answer, the result is **exit 3 (PARTIAL)**
- Secret values, source snippets and response bodies are never written to reports (gitleaks `--redact`)
- `mcp` sends only `initialize`, `notifications/initialized` and `tools/list` — **`tools/call` is never sent**, so no tool on your server is ever executed. Tool descriptions are attacker-controllable text and are never copied into the report; tool names are shown only if they are plain identifiers
- If any tool is missing or fails, the result is **exit 3 (PARTIAL)** — never reported as "clean"

## Use it as an agent skill

The repo root is a ready-made skill (`SKILL.md`, standard `name` + `description` frontmatter). Clone it into your agent's skills folder and just ask, e.g. *"security-check my app in ./my-app"*:

| Agent | Install |
|---|---|
| Claude Code | `git clone https://github.com/kims6305-bjk/app-security-guardian ~/.claude/skills/app-security-guardian` |
| Codex CLI | `git clone https://github.com/kims6305-bjk/app-security-guardian ~/.codex/skills/app-security-guardian` |
| Hermes Agent | `git clone https://github.com/kims6305-bjk/app-security-guardian ~/.hermes/skills/security/app-security-guardian` |
| OpenClaw | `git clone https://github.com/kims6305-bjk/app-security-guardian <workspace>/skills/app-security-guardian` |

Then run the one-time setup from [Install](#install) inside that folder. The skill tells the agent to confirm ownership before testing, stay on 127.0.0.1, and never print secret values.

## Install

```bash
brew install semgrep gitleaks osv-scanner nuclei   # macOS; on Linux use each tool's official installer
nuclei -update-templates                           # one-time template download
python3 fetch_rules.py                             # one-time download of Semgrep registry rules into rules/
```

Guardian itself is Python 3.9+ standard library only — no `pip install`.

## Usage

```bash
python3 guardian.py scan ./my-app --authorized

# start your app locally first, then:
python3 guardian.py blackbox http://127.0.0.1:3000/ --authorized
python3 guardian.py attack   http://127.0.0.1:3000/ --authorized   # full template set takes a few minutes

# MCP server running locally (Streamable HTTP endpoint):
python3 guardian.py mcp      http://127.0.0.1:8000/mcp --authorized
```

| Exit code | Meaning |
|---|---|
| `0` | nothing found (all tools ran) |
| `1` | candidates found — review them |
| `2` | refused (no `--authorized`, or a non-loopback target) |
| `3` | partial run — a tool was missing or failed. **Not** safe |

## `mcp` mode (v0.6)

AI agents call tools through MCP servers. A server that lists its tools to anyone who can reach the port — and offers tools that write, delete, send or execute — lets any local process or agent act on your behalf. A tool description can also carry instructions aimed at the model ("ignore previous instructions", "read ~/.ssh/id_rsa", "do not tell the user"), which the agent reads as trusted context.

`mcp` asks your server what it exposes, the way an agent would, and stops there:

1. `initialize` — a `401`/`403` answer means the server requires authentication: reported as **pass**, the tool list is not requested, exit 0.
2. `tools/list`, following `nextCursor` pagination (up to 10 pages); JSON and SSE (`text/event-stream`) responses and `Mcp-Session-Id` are handled.
3. Each tool is judged offline: write/exec words in its name (`delete_file`, `sendMail`, `file.upload`, Korean verbs such as 삭제·전송·실행), annotations `destructiveHint: true` or `readOnlyHint: false`, and hidden-instruction phrases anywhere in its definition.

| Finding | Severity |
|---|---|
| `mcp-unauthenticated` — tool list answered without credentials | medium |
| `mcp-write-tools` — write/exec-type tools reachable without credentials | high |
| `mcp-tool-poisoning` — hidden-instruction phrases in a tool definition (text not shown) | high |
| `bind` — listening on a non-loopback address | medium |

A server that is not MCP, a failed listing, or a page limit hit ends as **exit 3 (PARTIAL)**, never as clean. The report lists the methods actually sent (`requests`) and the number of tools seen (`tools_listed`).

Tried on a small public read-only MCP server run locally: 6 tools listed, one finding (`mcp-unauthenticated` — intended, the server is public by design), zero write tools, zero poisoning, and only the three read-only methods sent.

## How it is verified

```bash
python3 reports/run_tests.py
```

- **Unit tests** against synthetic fixtures: `fixtures/vuln-js` (intentionally vulnerable; the key in it is fake) must be flagged by every tool, and `fixtures/safe-js` must produce zero high-severity findings. Blackbox/attack/mcp tests run against throwaway servers on 127.0.0.1 (the fake MCP server records every method it receives, so a test fails if `tools/call` is ever sent).
- **Mutation testing**: the gate deliberately breaks the checks (e.g. drops traversal detection, reports a crashed Semgrep as clean, turns off `--redact`) and requires the tests to **fail** each time. A test suite that passes on broken code proves nothing.
- Current gate: 49 tests pass, 43/43 mutants killed.

## Hardening the agent applies (with your go-ahead)

When used as a skill, the agent turns findings into fixes: security headers (CSP, `X-Frame-Options: DENY`, `nosniff`), confining static file serving to the public dir, dropping a wildcard CORS, upgrading flagged packages, rotating leaked keys, and, on request, a **`robots.txt` that asks all crawlers to stay out** (`User-agent: *` / `Disallow: /`). Note: robots.txt is honored only by well-behaved bots. It is not access control, and it also hides the site from search engines. Each fix is re-checked with the same mode.

## Limitations

- Findings are **candidates for a human to confirm** — not a certification and not a full penetration test.
- `attack` is signature-based: it will not find business-logic flaws, auth bypasses or novel bug classes. When used as an agent skill, [SKILL.md](SKILL.md#manual-review-what-the-scanners-cannot-see) gives the agent a manual review checklist for these; its results depend on the agent and are not part of the exit code.
- `attack` sends about 17,000 requests, including POSTs. Run it against a throwaway copy, not an instance holding real data. A server with a tiny accept queue (Python's `http.server` defaults to 5) refuses most of them and ends as PARTIAL; raise `request_queue_size` and rerun.
- Data-flow (taint) coverage is whatever the public Semgrep rules provide.
- `mcp` judges tools by name, annotations and known phrases. A write tool with a harmless name and no annotation, or poisoning worded in a new way, is missed. Only Streamable HTTP is supported (no stdio, no legacy SSE transport), and it does not test the server's auth itself — only whether unauthenticated listing works.
- Use only on targets you own or are explicitly authorized to test.

## FAQ

### How do I security-scan my own web app locally without uploading the code?
Install the scanners once, then run `python3 guardian.py scan ./my-app --authorized` on the source and `blackbox` / `attack` against `http://127.0.0.1:PORT/` for the running app. Semgrep runs with `--metrics=off` on local rule files and osv-scanner uses an offline DB, so your source code never leaves the machine.

### Can I point it at a remote website?
No. Targets must be `http://127.0.0.1:PORT/`; remote hosts, https and `localhost` aliases are refused with exit code 2.

### Does a clean result mean my app is secure?
No. Exit 0 only means nothing was found while all tools ran; `attack` is signature-based and will not find business-logic flaws, auth bypasses or novel bug classes.

### Can it check my MCP server?
Yes, if it runs locally over Streamable HTTP: `python3 guardian.py mcp http://127.0.0.1:PORT/PATH --authorized`. It only lists tools (never calls them) and reports unauthenticated listing, write/exec tools and tool-poisoning phrases.

## License

This repository: Source-available, non-commercial — see [LICENSE](LICENSE) and [NOTICE](NOTICE). GitHub forks and pull requests are welcome; commercial use and redistribution outside a GitHub fork need written permission. Copies obtained before 2026-12-05 stay under MIT. The scanners it calls keep their own licenses (Semgrep LGPL-2.1, gitleaks MIT, osv-scanner Apache-2.0, nuclei MIT). Semgrep registry rules are **not redistributed** — `fetch_rules.py` downloads them for you.
