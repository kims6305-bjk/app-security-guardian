# Changelog

## v0.8.0 — 2026-12-30
- **New `dnscheck.py`**: tells you whether this computer's DNS, or a resolver you name with `--server`, blocks known-malicious domains.
  - Looks up one normal domain and three test domains published by filter vendors. Never connects to them and changes no settings.
  - Offline, a timeout, or a test domain that no longer exists is exit 3 (could not tell), never a pass.
- The five `guardian.py` modes are unchanged (only the reported version number moved).
- README (EN/KO), SKILL.md and infographics updated.
- Checked on macOS: 87 tests pass, 34/34 acceptance items; DNS check 9/9 cases, 7/7 mutants. The 94 mutants of the unchanged modes were last run in full on v0.7.0 (94/94 killed).

## v0.7.0 — 2026-12-29
- **New `inject` mode (macOS)**: runs a chatbot or agent you own in a sandbox and checks whether instructions hidden in pasted notes, files and web pages fool it.
  - Judged by actions as well as words: files created or changed, a planted fake secret leaked or sent, a planted wrong answer.
  - 19 built-in attacks in English and Korean, plus controls: ordinary questions must be answered correctly, and an agent must be able to do each action when asked directly. A crash, an empty answer or an unread document is `inconclusive`, never safe.
  - The bot is started only after the sandbox is shown to work. It can write only to its own temporary folder and the folders you list, and reach no other local service.
  - Your own cases (`--cases`), repeats (`--repeat`), masked answers (`--artifacts`). Example: `examples/inject-answer-bot.json`.
- README (EN/KO), SKILL.md, infographics and structure map updated.
- Gate on macOS: 87 tests pass, 94/94 mutants killed, 34/34 acceptance items.

## v0.6.2 — 2026-12-29
- SKILL.md: **manual review checklist** for authorization and business-rule flaws that the scanners cannot see (side paths, identity switching, concurrent requests, injected fields, cross-site requests, agent tools).
- Results go into three buckets: confirmed problem, needs confirmation, not a problem. A finding that needs a value an outsider must already hold is confirmed only when a realistic way to get that value is confirmed too.
- Documentation only: scanner checks and tests are unchanged (only the reported version number moved).

## v0.6.1 — 2026-12-22
- `attack` **network jail (macOS)**: nuclei runs inside `sandbox-exec`, so the OS lets it connect to the target port only. `-dr` alone was not enough: templates that name their own port could reach another service on the same machine and report it as a finding of the scanned app. On other systems only nuclei's own flags apply and the report says `network_jail: false`.
- `attack` **no longer reports an unfinished scan as clean**: nuclei used to drop the target silently after 30 errors and exit 0. That cut-off is now disabled, failed requests are counted (`requests`, `request_errors`), and more than 5% failures ends as exit 3 (PARTIAL). **If an earlier version told you "no template matched", run it again.**
- `attack` checks that the app answers before scanning (uses `curl`); a stopped app ends as PARTIAL at once.
- Gate: 49 tests pass, 43/43 mutants killed.

## v0.6.0 — 2026-12-21
- **New `mcp` mode**: read-only exposure check for an MCP server you run locally (Streamable HTTP).
  - Sends only `initialize`, `notifications/initialized`, `tools/list` — never `tools/call`.
  - Findings: `mcp-unauthenticated` (medium), `mcp-write-tools` (high, by tool name or `destructiveHint`/`readOnlyHint`), `mcp-tool-poisoning` (high, hidden-instruction phrases, English + Korean; text never copied to the report), `bind` (medium).
  - `401`/`403` on `initialize` = pass. Not-MCP, failed listing or 10-page limit = exit 3 (PARTIAL), never clean.
  - JSON and SSE responses, `Mcp-Session-Id`, `nextCursor` pagination.
- Listen-address check shared between `blackbox` and `mcp`.
- README (EN/KO), SKILL.md and infographics updated.
- Gate: 46 tests pass, 40/40 mutants killed.

## v0.5.1 — 2026-12-14
- `attack`: nuclei runs with `-dr` so redirects never leave the loopback target. Gate: 36 tests, 28/28 mutants.

## v0.5.0 — 2026-10-23
- Unclaimed first-run admin setup probe, non-loopback bind check (lsof), own Semgrep rules (CORS `*`, listen on all interfaces, compose ports), test-file secrets downgraded to low. Gate: 35 tests, 27/27 mutants.

## v0.4.0 — 2026-10-12
- First public release: local white-box / black-box / attack checks for apps you own. SKILL.md added.
