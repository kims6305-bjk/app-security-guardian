# Changelog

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
