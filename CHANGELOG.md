# Changelog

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
