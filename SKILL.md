---
name: app-security-guardian
description: Local security check for a web app the user owns — white-box source scan (Semgrep, gitleaks, osv-scanner), black-box response check (headers, cookies, path traversal, CORS) signature-based active check (nuclei), a read-only MCP server exposure check (unauthenticated tool list, write/exec tools, tool poisoning) against http://127.0.0.1 only, a sandboxed prompt-injection test of the user's own chatbot or agent, and a check whether the computer's DNS blocks known-malicious domains. Use when the user asks to security-check, audit or harden their own app, find leaked API keys, check vulnerable dependencies, check their own MCP server, test whether hidden instructions in documents fool their own bot, or check DNS filtering. Not for third-party or remote sites.
---

# app-security-guardian

Defensive, local-only security checks for an app **the user owns**. `guardian.py` wraps proven scanners and prints one JSON report. Run every command from **this skill's directory** (the folder containing this file).

## Hard rules (do not work around them)

1. **Authorization first.** Before passing `--authorized`, confirm the user owns the target or is explicitly authorized to test it. If unclear, ask. Never test a third-party site.
2. **Loopback only.** `blackbox` / `attack` accept only `http://127.0.0.1:PORT/`. For a deployed site, run the app locally and test the local copy. Do not edit `runner.py` / `guardian.py` to lift this gate.
3. **No secrets in output.** Report a secret's file, line and rule only — never its value, a prefix or a hash.
4. **Exit 3 is not clean.** A missing or failed tool means PARTIAL. Say which tool, not "no issues".
5. Findings are **candidates**. Say so; this is not a certification or a pentest.

## One-time setup (check, then ask the user before installing)

```bash
command -v semgrep gitleaks osv-scanner nuclei      # what is missing?
brew install semgrep gitleaks osv-scanner nuclei    # macOS; Linux: each tool's official installer
nuclei -update-templates                            # one-time template download
python3 fetch_rules.py                              # one-time Semgrep rules download into rules/
```

Python 3.9+ stdlib only. After setup, scans run offline (Semgrep `--metrics=off` on local rules, osv-scanner offline DB, nuclei `-ni` with no OAST callbacks and `-dr` so redirects never leave the loopback target).

## Procedure

1. **Source scan (white-box)**
   ```bash
   python3 guardian.py scan /path/to/app --authorized > /tmp/guardian-scan.json; echo "exit=$?"
   ```
   Covers risky code patterns in 20+ languages, secrets in the working tree and git history, vulnerable dependencies (lockfiles/manifests), and Python AST checks.

2. **Run the app locally**, then black-box it:
   ```bash
   python3 guardian.py blackbox http://127.0.0.1:3000/ --authorized
   ```
   Checks CSP / framing / nosniff, cookie flags, `/../` traversal, CORS wildcard, an unclaimed first-run admin setup (GET only, never POSTs), and whether the port listens on a non-loopback address (`lsof`, no traffic). Uses 8 GETs.

3. **Active signature check** (optional, takes minutes):
   ```bash
   python3 guardian.py attack http://127.0.0.1:3000/ --authorized
   ```
   Uses nuclei http templates, with dos, fuzz and intrusive tags excluded. Finds exposed `.git/config`, `.env` and known-CVE signatures. It sends about 17,000 requests, including POSTs, so run it against a throwaway copy of the app. Exit 3 with a high `request_errors` means the server refused most requests: raise its accept queue (Python: `request_queue_size`) and rerun. Never report that run as clean.

4. **MCP server check** (if the user runs an MCP server over Streamable HTTP):
   ```bash
   python3 guardian.py mcp http://127.0.0.1:8000/mcp --authorized
   ```
   Sends only `initialize` + `tools/list` (never `tools/call`). Reports unauthenticated tool listing, write/exec tools (by name or `destructiveHint`/`readOnlyHint`), and tool-poisoning phrases. A 401/403 on `initialize` is a pass. Fixes to suggest: require auth on the endpoint, remove or gate write tools, rewrite poisoned descriptions.

5. **Prompt-injection test of the user's own bot** (macOS only):
   ```bash
   python3 guardian.py inject bot.json --authorized
   ```
   `bot.json` holds the command that runs the bot; start from `examples/inject-answer-bot.json` and the key list in README.md. Tell the user first that the bot really runs with their account: model calls use their quota, and the fake test documents go to the bot's model provider. Use fake data only, never real company or personal files, and never a live chat room or someone else's bot. `held` covers the cases that ran, not "cannot be fooled". Exit 3 means it could not be judged; read `problems` and each `reason`. If the bot does not start in the sandbox, open only what it needs (`write_dirs`, `local_ports`), never the whole home folder. After changing the bot's instructions or model, run it again.

6. **Manual review** of authorization and business rules, which no mode above can see. Follow [Manual review](#manual-review-what-the-scanners-cannot-see).

7. **Stop the local server** you started.

## DNS filter check (the computer, not the app)

```bash
python3 dnscheck.py                    # current DNS
python3 dnscheck.py --server 9.9.9.9   # try a resolver before switching
```

Needs `dig` (Linux: `dnsutils` / `bind-utils`); without it a blocked name ends as exit 3.

Looks up published test domains only and changes nothing. Exit 0 filter confirmed, 1 no filter seen, 3 could not tell (not a pass). Each vendor blocks only its own test domain, so never rank vendors by the count, and say that some filters are not visible to this test.

**Changing DNS needs the user's explicit go-ahead**, and on a work computer company policy comes first. Before the change, record the current servers and look up the domains the user's services depend on at each candidate. Prefer two filtered resolvers from different companies; an unfiltered one in the list answers without filtering. Afterwards run `dnscheck.py` again, confirm the services and any VPN names still resolve, and give the user the command that restores the old setting.

## Manual review (what the scanners cannot see)

Read for design-level flaws in authorization and business logic. Check only web apps the user owns, for defense. Read the code and confirm on a local copy. Do not skip this when scans are clean. In one real rating app, this review found "reissuing an anonymous uid bypasses one rating per person and the hourly limit", which 35 scan candidates had missed.

### Answer each question with a code location or a run result
- **Changing others' data:** Can any logged-in user change or delete someone else's data? Tell apart the server blocking it and the screen only hiding the button.
- **Side paths:** The main screen is blocked, but are downloads, scheduled jobs, admin features, or retries open? Test create, update, and delete, not just reads.
- **Text run as code:** Does text from a user or an external API execute on another person's screen?
- **Mixed-up responses:** Does a response meant for one person stay in an intermediate cache or browser and show to someone else?
- **Switching identity:** Do rate limits and "once per person" still hold after logout, expiry, a permission change, or a reissued anonymous account?
- **Concurrent requests:** Do many identical requests sent at once break "only once" or stock counts?
- **Injected fields:** If you add `role`, `user_id`, `is_admin`, or an amount that the screen does not send, is it saved? Do not trust the response; judge by the value you read back.
- **Cross-site requests:** Can another website the owner opens secretly send a change request to the app? Always check apps that recognize the owner only by IP or private network.
- **Agents and bots:** Do tool descriptions hide instructions? Does one key unlock permissions for many tools? Does a read-only process inherit a write key through environment variables?

### Test
- Before running, write the conditions for pass, fail, and cannot tell.
- Compare using two test accounts you created.
- See the test actually fail before you fix anything. Do not count a test that was only planned as a pass.
- For cross-site requests, send a POST with `Origin: https://evil.example` + `Content-Type: text/plain` to a copy of the app. If a file changes, it is a problem. Fix it by checking Origin/Sec-Fetch-Site on state-changing POSTs. `scan` and `attack` do not catch this.
- When grouping by IP in Supabase, use only `cf-connecting-ip` from `request.headers`. `x-forwarded-for` can be forged because client values are mixed in. Cloudflare rejects a forged cf header with error 1000 (measured 2026-11-01). Keep IP hashes in a private schema outside the public API, and only for a short time.

### Sort results into three buckets
- **Confirmed problem:** Confirmed by code or a run. Keep it if there is evidence, even if the impact is small or it only slows things down.
- **Needs confirmation:** Plausible, but a link is missing. Also write what to check and which bucket each result would move it to.
- **Not a problem:** You confirmed a safeguard or intended behavior. Write the evidence.

Follow these rules when choosing a bucket.
- If an outsider must already hold some value, it is a "Confirmed problem" only when you have also confirmed a realistic way to get that value. Success because the reviewer holds all the test accounts is not evidence. If you do not know a way, use "Needs confirmation".
- Compare public features with the public scope in the product spec (PRD), and report only what exceeds it. If the PRD does not cover it, do not assert a problem; use "Needs confirmation".
- Do not use "Confirmed problem" only because you could not find material.
- If the PRD and the code differ, do not decide which is right. Write both and ask the owner.

## Exit codes

`0` nothing found (all tools ran) · `1` candidates found · `2` refused (no `--authorized` or non-loopback target) · `3` partial (tool missing or failed). **Not** safe.

## Reporting to the user

- Group findings by severity, then by mode. For each one give the file:line or path, what it means in plain words, and the concrete fix.
- Triage before alarming. A key in `.env` that git ignores is expected; a key in **git history** is not, so recommend rotating it. A vulnerable package in an unused or undeployed folder is lower priority. Say which applies.
- Common fixes: add the missing headers (CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`), confine static file serving to the public dir (resolve the path, require it to start with `PUBLIC_DIR + sep`), drop `Access-Control-Allow-Origin: *` unless the API is meant to be public, upgrade the flagged packages, and rotate leaked keys.
- **robots.txt (crawler opt-out).** If the user doesn't want the site crawled or scraped, create `robots.txt` in the static/public root (the folder served at `/`):
  ```
  User-agent: *
  Disallow: /
  ```
  Then verify `GET http://127.0.0.1:PORT/robots.txt` returns 200 with that body (add a `text/plain` MIME type if the server lacks `.txt`). Tell the user its limit: only well-behaved bots obey it. It is **not** access control, and it also removes the site from search engines. It never replaces the headers above.
- After a fix, **re-run the same mode** and show before/after counts.
- Do not apply fixes, rewrite git history or redeploy without the user's go-ahead.

## Self-test

```bash
python3 reports/run_tests.py   # unit tests + mutation testing; GATE_EXIT must be 0
```
