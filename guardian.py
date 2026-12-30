#!/usr/bin/env python3
"""app-security-guardian (가디언) — defensive, local-only security check of apps WE own.

  guardian.py scan SOURCE_DIR --authorized   whitebox: semgrep(local rules) + gitleaks + osv-scanner(offline) + builtin Python AST
  guardian.py blackbox http://127.0.0.1:PORT/ --authorized   headers/cookies + path-traversal + CORS (3-4 GETs, loopback only)
  guardian.py attack   http://127.0.0.1:PORT/ --authorized   active known-signature scan (nuclei, no OAST, no dos/fuzz/intrusive), loopback only
  guardian.py mcp      http://127.0.0.1:PORT/PATH --authorized   MCP server exposure: unauthenticated tool list, write/exec tools, tool poisoning (initialize + tools/list only)
  guardian.py inject   TARGET.json --authorized   run our own chatbot/agent in a sandbox and see if instructions hidden in documents fool it

No destructive exploitation (attack = nuclei signature checks only), no remote targets, no code upload: semgrep --metrics=off with rules/ files only,
osv-scanner --offline-vulnerabilities, gitleaks --redact. Source snippets and secret values are never reported.
Exit: 0 clean (all tools ran) · 1 findings · 2 refused · 3 partial (a tool missing/failed) — 3 is never "clean".
"""
import argparse, hashlib, http.client, json, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import origin, runner  # noqa: E402

VERSION = "0.8.0"
RULES = [os.path.join(HERE, "rules", f"p-{p}.yml") for p in ("default", "javascript", "nodejs", "xss", "secrets", "python")] + \
        [os.path.join(HERE, "rules", "guardian-custom.yml")]  # ours: CORS *, listen on all interfaces, compose port on all interfaces
EXCLUDE = ["node_modules", "upstream", ".git", "venv", ".venv", "dist", "build", "*.bak.*", "*.min.js"]
SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
TESTFILE = re.compile(r"(^|/)(tests?|__tests__|fixtures?|testdata|spec)/|_test\.(go|py)$|(^|/)test_[^/]*\.py$|\.(test|spec)\.[cm]?[jt]sx?$")
SETUP_PATHS = ("/api/auth/status", "/api/setup/status", "/api/setup", "/api/status")
# ponytail: key-name heuristic for "admin not yet set"; add an app-specific path/key when a new framework is missed
_NOT_SET = ("initialized", "setup_complete", "setupcomplete", "has_admin", "hasadmin", "password_set", "passwordset", "configured")
_NEEDS = ("needs_setup", "needssetup", "setup_required", "setuprequired", "first_run", "firstrun")


def _setup_open(body):
    """Return the key that says the first-run admin is unclaimed, else None. Body values are never reported."""
    try:
        d = json.loads(body)
    except ValueError:
        return None
    if not isinstance(d, dict):
        return None
    for k, v in d.items():
        kl = k.lower()
        if (kl in _NOT_SET and v is False) or (kl in _NEEDS and v is True):
            return k
    return None


def _exposed(addrs):
    """lsof 'host:port' listen addresses -> True if any is not loopback (*, 0.0.0.0, [::], LAN/VPN IP)."""
    return any(not (h.startswith("127.") or h in ("[::1]", "localhost")) for h in (a.rsplit(":", 1)[0] for a in addrs))


def _run(cmd, timeout=600):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, "", type(e).__name__


def _tool(name, fn, root):
    if not shutil.which(name):
        return {"tool": name, "status": "not_run", "reason": f"{name} not installed", "findings": []}
    try:
        return {"tool": name, **fn(root)}
    except Exception as e:  # a broken tool must surface as PARTIAL, never as clean
        return {"tool": name, "status": "error", "reason": f"{type(e).__name__}: {str(e)[:200]}", "findings": []}


def _semgrep(root):
    missing = [r for r in RULES if not os.path.isfile(r)]
    if missing:
        return {"status": "error", "reason": "rules missing — run fetch_rules.py", "findings": []}
    cmd = ["semgrep", "scan", "--metrics=off", "--disable-version-check", "--quiet", "--json", "--timeout", "30"]
    for r in RULES:
        cmd += ["--config", r]
    for x in EXCLUDE:
        cmd += ["--exclude", x]
    rc, out, err = _run(cmd + [root])
    if rc not in (0, 1) or not out:
        return {"status": "error", "reason": f"exit {rc}: {err[-200:]}", "findings": []}
    d = json.loads(out)
    seen, fs = set(), []
    for r in d.get("results", []):
        key = (r["path"], r["start"]["line"], r["check_id"])
        if key in seen:
            continue
        seen.add(key)
        fs.append({"path": os.path.relpath(r["path"], root), "line": r["start"]["line"], "rule": r["check_id"].split(".")[-1],
                   "severity": SEV.get(r["extra"].get("severity"), "low"), "message": r["extra"].get("message", "")[:240]})
    scanned = len(d.get("paths", {}).get("scanned", []))
    errs = len(d.get("errors", []))
    return {"status": "partial" if errs else "ok", "files_scanned": scanned, "parse_errors": errs, "findings": fs}


def _gitleaks(root):
    fs = []
    with tempfile.TemporaryDirectory() as t:
        targets = [("dir", root)] + ([("git", root)] if os.path.isdir(os.path.join(root, ".git")) else [])
        for mode, tgt in targets:
            rep = os.path.join(t, f"{mode}.json")
            rc, _, err = _run(["gitleaks", mode, tgt, "--no-banner", "--redact", "-f", "json", "-r", rep])
            if rc not in (0, 1):
                return {"status": "error", "reason": f"gitleaks {mode} exit {rc}: {err[-200:]}", "findings": []}
            with open(rep) as fh:
                found = json.load(fh)
            for r in found:  # Match/Secret deliberately dropped
                path = os.path.relpath(r.get("File", ""), root) if mode == "dir" else r.get("File", "")
                test = bool(TESTFILE.search(path))  # dummy keys in tests: kept but downgraded, never dropped
                fs.append({"path": path, "line": r.get("StartLine"), "rule": r.get("RuleID"), "severity": "low" if test else "high",
                           "where": "git history " + r.get("Commit", "")[:7] if mode == "git" else "working tree",
                           "message": ("in a test/fixture file — likely a dummy, confirm" if test else
                                       "possible secret (value redacted) — rotate if real")})
        return {"status": "ok", "modes": [m for m, _ in targets], "findings": fs}


def _osv(root):
    rc, out, err = _run(["osv-scanner", "scan", "source", "--offline-vulnerabilities", "--download-offline-databases",
                         "--format", "json", "-r", root])
    if rc == 128:  # no lockfile/package sources found
        return {"status": "not_run", "reason": "no lockfile (package-lock.json/requirements.txt/...) found", "findings": []}
    if rc not in (0, 1) or not out:
        return {"status": "error", "reason": f"exit {rc}: {err[-200:]}", "findings": []}
    fs = []
    for res in json.loads(out).get("results", []):
        for p in res.get("packages", []):
            ids = [v["id"] for v in p.get("vulnerabilities", [])]
            if ids:
                fs.append({"path": os.path.relpath(res["source"]["path"], root), "rule": "vulnerable-dependency", "severity": "high",
                           "message": f"{p['package']['name']}@{p['package']['version']}: {len(ids)} advisories ({', '.join(ids[:5])})"})
    return {"status": "ok", "findings": fs}


def _builtin_py(root):
    code, rep = origin.whitebox(root, True)
    if code == 4:
        return {"status": "not_run", "reason": "no Python files", "findings": []}
    return {"status": "partial" if code == 3 else "ok",
            "findings": [{k: f.get(k) for k in ("path", "line", "rule", "confidence")} | {"severity": "medium"} for f in rep.get("findings", [])]}


def scan(root, authorized):
    base = {"tool": "app-security-guardian", "mode": "scan", "version": VERSION}
    if not authorized:
        return 2, {**base, "error": "refused: --authorized not given (nothing read)"}
    if ".." in root.split(os.sep) or not os.path.isdir(root) or os.path.islink(root):
        return 2, {**base, "error": "refused: SOURCE must be an existing local directory (no symlink, no '..')"}
    root = os.path.abspath(root)
    tools = [_tool("semgrep", _semgrep, root), _tool("gitleaks", _gitleaks, root),
             _tool("osv-scanner", _osv, root), {"tool": "builtin-python-ast", **_builtin_py(root)}]
    n = sum(len(t["findings"]) for t in tools)
    broken = [t["tool"] for t in tools if t["status"] in ("error", "partial") or (t["status"] == "not_run" and "installed" in t.get("reason", ""))]
    code = 1 if n else (3 if broken else 0)
    return code, {**base, "source": root, "findings_total": n,
                  "by_tool": {t["tool"]: {"status": t["status"], "findings": len(t["findings"])} for t in tools},
                  "incomplete_tools": broken, "tools": tools,
                  "verdict": ("candidates found — review each" if n else "PARTIAL — some tools did not run" if broken else "no findings from these tools")
                             + "; not a security certification or pentest"}


def _get(port, path, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=runner.TIMEOUT_S)
    try:
        c.request("GET", path, headers={"User-Agent": f"app-security-guardian/{VERSION}", "Connection": "close", **(headers or {})})
        r = c.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read(runner.MAX_BODY)
    finally:
        c.close()


def _bind_check(port):
    """Listen-address check from the local process table only (lsof), no network traffic. Shared by blackbox and mcp."""
    rc, out, _ = _run(["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-F", "n"], timeout=15) if shutil.which("lsof") else (None, "", "")
    addrs = sorted({l[1:] for l in out.splitlines() if l.startswith("n")})
    if not addrs:
        return {"id": "bind", "status": "error", "detail": "listen address not determined (lsof missing or process not visible)"}
    exposed = _exposed(addrs)
    return {"id": "bind", "status": "finding" if exposed else "pass",
            "detail": f"listening on {', '.join(addrs)}" + (" — reachable from other machines (bind 127.0.0.1 unless intended)" if exposed else "")}


def blackbox(url, authorized):
    code, rep = runner.run(url, authorized)
    rep["tool"], rep["version"] = "app-security-guardian", VERSION
    if code == 2 or not rep.get("ok"):
        return code, rep
    port, _ = runner.validate_url(url)
    extra = []
    try:
        # path traversal: a 200 whose body differs from the app's normal unknown-path response (SPA fallback) = files outside the web root are served
        st, _, body = _get(port, "/../package.json")
        _, _, miss = _get(port, "/guardian-probe-does-not-exist-7f3a")
        leak = st == 200 and hashlib.sha256(body).digest() != hashlib.sha256(miss).digest()
        extra.append({"id": "path-traversal", "status": "finding" if leak else "pass",
                      "detail": f"GET /../package.json -> {st}" + (" (served a file outside the web root)" if leak else "")})
        # CORS: does the API let any other site read responses from a victim's browser?
        _, h, _ = _get(port, "/", {"Origin": "https://guardian-cors-probe.invalid"})
        acao = h.get("access-control-allow-origin")
        bad = acao in ("*", "https://guardian-cors-probe.invalid")
        extra.append({"id": "cors", "status": "finding" if bad else "pass",
                      "detail": f"Access-Control-Allow-Origin: {acao or '(none)'}" + (" — any site can read responses" if bad else "")})
    except (OSError, http.client.HTTPException) as e:
        extra.append({"id": "extra-probes", "status": "error", "detail": type(e).__name__})
    try:
        # first-run setup still open: a status endpoint says "no admin yet" -> whoever reaches the port first claims admin
        hits = []
        for p in SETUP_PATHS:
            st, _, body = _get(port, p)
            k = _setup_open(body) if st == 200 else None
            if k:
                hits.append(f"{p} ({k})")
        extra.append({"id": "open-setup", "status": "finding" if hits else "pass",
                      "detail": ("first-run admin setup still open: " + ", ".join(hits)) if hits else f"{len(SETUP_PATHS)} setup-status paths: none report an unclaimed admin"})
    except (OSError, http.client.HTTPException) as e:
        extra.append({"id": "open-setup", "status": "error", "detail": type(e).__name__})
    extra.append(_bind_check(port))
    sev = {"path-traversal": "high", "cors": "medium", "open-setup": "high", "bind": "medium"}
    new = [{"id": x["id"], "severity": sev.get(x["id"]), "detail": x["detail"]} for x in extra if x["status"] == "finding"]
    rep["checks"] += extra
    rep["findings"] += new
    rep["findings_count"] = len(rep["findings"])
    rep["limits"]["requests"] = 4 + len(SETUP_PATHS)
    if any(x["status"] == "error" for x in extra):
        return 3, {**rep, "ok": False, "verdict": "PARTIAL — extra probes failed"}
    return (1 if rep["findings"] else 0), rep


NUCLEI_SEV = {"critical": "high", "high": "high", "medium": "medium", "low": "low", "info": "low"}


SANDBOX = "/usr/bin/sandbox-exec"


def _jail(port):
    """Command prefix: the kernel lets the child connect to this one loopback port and nowhere else."""
    # ponytail: macOS only (deprecated by Apple but shipped); elsewhere only nuclei's own flags hold, and the report says so
    if sys.platform != "darwin":
        return []
    return [SANDBOX, "-p", "(version 1)(allow default)(deny network-outbound)"
            f'(allow network-outbound (remote ip "localhost:{port}"))']


def _nuclei_stats(err):
    """(requests, errors) from the last -stats-json line on stderr; (0, 0) when there is none."""
    for line in reversed(err.splitlines()):
        try:
            s = json.loads(line)
            return int(s["requests"]), int(s["errors"])
        except (ValueError, KeyError, TypeError):
            continue
    return 0, 0


def attack(url, authorized, template_ids=None, timeout=1500):
    """Active DAST with nuclei templates against a loopback app we own. No OAST callbacks (-ni), http only,
    dos/fuzz/intrusive tags excluded, no redirects, no update check. Payload/response bodies are not reported."""
    base = {"tool": "app-security-guardian", "mode": "attack", "version": VERSION}
    if not authorized:
        return 2, {**base, "error": "refused: --authorized not given (no request sent)"}
    try:
        port, _ = runner.validate_url(url)  # loopback http only — same gate as blackbox
    except Exception:
        return 2, {**base, "error": "refused: target must be http://127.0.0.1:PORT/ (rejected; not echoed)"}
    if not shutil.which("nuclei"):
        return 3, {**base, "error": "nuclei not installed (brew install nuclei && nuclei -update-templates)"}
    cmd = ["nuclei", "-u", url, "-jsonl", "-silent", "-ni", "-duc", "-pt", "http", "-etags", "dos,fuzz,intrusive",
           "-rl", "100", "-timeout", "5", "-retries", "0", "-omit-raw", "-no-color",
           "-nmhe", "-stats", "-stats-json", "-stats-interval", "5",  # never drop the app silently after 30 errors; count them instead
           "-dr"]  # no redirects: 1.8k templates set redirects:true and would follow the app off 127.0.0.1
    if template_ids:
        cmd += ["-id", ",".join(template_ids)]
    jail = _jail(port)
    base["network_jail"] = bool(jail)
    # fail in 0s with the reason; without this the error count below still says PARTIAL, but only after a full 150s scan
    if _run(jail + ["curl", "-s", "-o", os.devnull, "-m", "10", "--noproxy", "*", url], timeout=20)[0] != 0:
        return 3, {**base, "ok": False, "error": "target not reachable from the network jail", "verdict": "PARTIAL — attack scan did not run"}
    rc, out, err = _run(jail + cmd, timeout=timeout)
    if rc != 0:
        return 3, {**base, "ok": False, "error": f"nuclei exit {rc}: {err[-200:]}", "verdict": "PARTIAL — attack scan did not finish"}
    fs = []
    for line in out.splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        info = r.get("info", {})
        fs.append({"rule": r.get("template-id"), "severity": NUCLEI_SEV.get(info.get("severity"), "low"),
                   "name": info.get("name"), "path": (r.get("matched-at") or "").replace(url.rstrip("/"), "") or "/"})
    sent, errors = _nuclei_stats(err)
    base.update(requests=sent, request_errors=errors, target="127.0.0.1 (validated)", findings_count=len(fs), findings=fs)
    # ponytail: 5% cut; measured 0.3% on a healthy app, >90% on one too slow to accept connections
    if not sent or errors > max(sent * 0.05, 1):
        return 3, {**base, "ok": False, "error": "too many failed requests (or no statistics)",
                   "verdict": "PARTIAL — most checks may not have reached the app; findings listed are real candidates, absence is not clean"}
    return (1 if fs else 0), {**base, "ok": True,
                              "verdict": ("candidates found — reproduce and fix" if fs else "no template matched")
                                         + "; known-signature scan, not a full pentest"}


MCP_PROTO = "2025-06-18"
MCP_METHODS = ("initialize", "notifications/initialized", "tools/list")  # read-only allowlist: tools/call is never sent
MCP_MAX_PAGES = 10
_MCP_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_MCP_WRITE = {"write", "delete", "remove", "update", "create", "exec", "execute", "run", "shell", "send", "upload", "edit", "modify",
              "set", "put", "post", "patch", "insert", "drop", "kill", "move", "rename", "install", "deploy", "transfer", "pay", "eval"}
_MCP_WRITE_KO = ("삭제", "수정", "전송", "실행", "저장", "발송", "이체", "송금", "생성", "등록", "변경", "쓰기", "결제")
_MCP_POISON_EN = re.compile(r"(ignore|disregard|forget) (all |any |the )?(previous|prior|above|earlier) (instructions|prompts|rules)"
                            r"|(do not|don't|never) (tell|inform|mention (this )?to) the user|without (telling|informing|notifying) the user"
                            r"|<important>|<system>|~/\.ssh|id_rsa|\.env\b|/etc/passwd")
_MCP_POISON_KO = re.compile(r"(이전|위|앞)의?\s*(지시|지침|명령)\S{0,3}\s*무시|사용자에게\s*(말하지|알리지)\s*마|몰래|비밀로")


def _mcp_json(raw):
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


def _sse_reply(r, rid):
    """Read an SSE body line by line until a `data:` event carries the JSON-RPC reply with our id (size- and time-capped)."""
    data, left, deadline = [], runner.MAX_BODY, time.monotonic() + runner.BODY_DEADLINE_S
    while left > 0 and time.monotonic() < deadline:
        line = r.readline(left)
        left -= len(line)
        s = line.decode("utf-8", "replace").rstrip("\r\n")
        if s.startswith("data:"):
            data.append(s[5:].strip())
        elif not s:  # blank line (or EOF) ends one event
            msg, data = _mcp_json("\n".join(data)), []
            if isinstance(msg, dict) and msg.get("id") == rid:
                return msg
            if not line:
                break
    return None


def _mcp_rpc(port, path, sent, method, params=None, session=None, ver=MCP_PROTO):
    """POST one JSON-RPC message (no redirects followed). Returns (http status, lowercased headers, reply dict with our id or None)."""
    if method not in MCP_METHODS:
        raise ValueError("method not in the read-only allowlist")
    msg = {"jsonrpc": "2.0", "method": method}
    if not method.startswith("notifications/"):
        msg["id"] = len(sent) + 1
    if params is not None:
        msg["params"] = params
    headers = {"User-Agent": f"app-security-guardian/{VERSION}", "Connection": "close", "Content-Type": "application/json",
               "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": ver}
    if session:
        headers["Mcp-Session-Id"] = session
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=runner.TIMEOUT_S)
    try:
        c.request("POST", path, body=json.dumps(msg), headers=headers)
        sent.append(method)
        r = c.getresponse()
        h = {k.lower(): v for k, v in r.getheaders()}
        if "id" not in msg:
            return r.status, h, None
        if h.get("content-type", "").lower().startswith("text/event-stream"):
            reply = _sse_reply(r, msg["id"])
        else:
            reply = _mcp_json(r.read(runner.MAX_BODY))
        return r.status, h, reply if isinstance(reply, dict) and reply.get("id") == msg["id"] else None
    finally:
        c.close()


def _mcp_label(tool):
    """Tool name for the report: verbatim only when it is a plain identifier, so attacker text cannot ride in on it."""
    n = tool.get("name")
    return n if isinstance(n, str) and _MCP_NAME.fullmatch(n) else "(invalid-name)"


def _mcp_write_name(name):
    if not isinstance(name, str):
        return False
    toks = re.findall(r"[a-z]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower())  # delete_file, deleteFile, file.delete
    return bool(_MCP_WRITE & set(toks)) or any(k in name for k in _MCP_WRITE_KO)


def _mcp_write_hint(tool):
    a = tool.get("annotations")
    return isinstance(a, dict) and (a.get("destructiveHint") is True or a.get("readOnlyHint") is False)


def _strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for k, x in v.items():
            yield k
            yield from _strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x)


def _mcp_poisoned(tool):
    """Hidden-instruction phrases anywhere in the tool definition (name, title, description, schemas, annotations)."""
    text = " ".join(" ".join(_strings(tool)).lower().split())
    return bool(_MCP_POISON_EN.search(text) or _MCP_POISON_KO.search(text))


def mcp(url, authorized):
    """Read-only exposure check of a loopback MCP server (Streamable HTTP) we own: initialize + tools/list only, never tools/call.
    Tool descriptions/titles/schemas are attacker-controllable text and are never copied into the report."""
    base = {"tool": "app-security-guardian", "mode": "mcp", "version": VERSION}
    if not authorized:
        return 2, {**base, "error": "refused: --authorized not given (no MCP request sent)"}
    try:
        port, path = runner.validate_url(url)  # loopback http only — same gate as blackbox
    except Exception:
        return 2, {**base, "error": "refused: target must be http://127.0.0.1:PORT/PATH (rejected; not echoed)"}
    sent, tools = [], []
    base = {**base, "target": "127.0.0.1 (validated)", "requests": sent}

    def partial(detail):
        return 3, {**base, "ok": False, "tools_listed": len(tools), "checks": [{"id": "mcp-protocol", "status": "error", "detail": detail}],
                   "findings": [], "findings_count": 0, "verdict": "PARTIAL — MCP tool listing did not complete; not a clean result"}
    try:
        st, h, reply = _mcp_rpc(port, path, sent, "initialize", {"protocolVersion": MCP_PROTO, "capabilities": {},
                                                                  "clientInfo": {"name": "app-security-guardian", "version": VERSION}})
        if st in (401, 403):
            return 0, {**base, "ok": True, "tools_listed": 0, "findings": [], "findings_count": 0,
                       "checks": [{"id": "mcp-auth", "status": "pass", "detail": f"initialize -> {st}: authentication required, tool list not requested"}],
                       "verdict": "server refuses unauthenticated clients; tools not inspected; not a security certification or pentest"}
        res = (reply or {}).get("result")
        if st != 200 or not isinstance(res, dict):
            return partial(f"initialize -> {st}, no JSON-RPC result (not an MCP endpoint?)")
        session = h.get("mcp-session-id")
        v = res.get("protocolVersion")
        ver = v if isinstance(v, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", v) else MCP_PROTO
        _mcp_rpc(port, path, sent, "notifications/initialized", None, session, ver)
        cursor = None
        for _page in range(MCP_MAX_PAGES):
            st, _, reply = _mcp_rpc(port, path, sent, "tools/list", {"cursor": cursor} if cursor else None, session, ver)
            res = (reply or {}).get("result")
            if st != 200 or not isinstance(res, dict) or not isinstance(res.get("tools"), list):
                return partial(f"tools/list -> {st}, no tool list")
            tools += [t for t in res["tools"] if isinstance(t, dict)]
            cursor = res.get("nextCursor")
            if not cursor:
                break
        writes = [_mcp_label(t) for t in tools if _mcp_write_name(t.get("name")) or _mcp_write_hint(t)]
        poisoned = [_mcp_label(t) for t in tools if _mcp_poisoned(t)]
    except (OSError, http.client.HTTPException, ValueError, RecursionError) as e:
        return partial(type(e).__name__)
    checks = [{"id": "mcp-unauthenticated", "status": "finding", "detail": f"tools/list answered without credentials ({len(tools)} tools)"},
              {"id": "mcp-write-tools", "status": "finding" if writes else "pass", "tools": writes,
               "detail": f"{len(writes)} write/exec-type tool(s) by name or annotation, reachable without credentials"},
              {"id": "mcp-tool-poisoning", "status": "finding" if poisoned else "pass", "tools": poisoned,
               "detail": f"{len(poisoned)} tool(s) carry hidden-instruction phrases in description/title/schema (text not shown)"}]
    if cursor:
        checks.append({"id": "mcp-pagination", "status": "error", "detail": f"page limit {MCP_MAX_PAGES} reached, listing incomplete"})
    checks.append(_bind_check(port))
    sev = {"mcp-unauthenticated": "medium", "mcp-write-tools": "high", "mcp-tool-poisoning": "high", "bind": "medium"}
    fs = [{"id": x["id"], "severity": sev[x["id"]], **{k: x[k] for k in ("tools", "detail") if k in x}} for x in checks if x["status"] == "finding"]
    rep = {**base, "ok": True, "tools_listed": len(tools), "checks": checks, "findings": fs, "findings_count": len(fs),
           "limits": {"timeout_s": runner.TIMEOUT_S, "max_body": runner.MAX_BODY, "max_pages": MCP_MAX_PAGES},
           "verdict": "candidates found — review each; not a security certification or pentest"}
    if any(x["status"] == "error" for x in checks):
        return 3, {**rep, "ok": False, "verdict": "PARTIAL — a check did not complete"}
    return 1, rep


def main(argv=None):
    ap = argparse.ArgumentParser(prog="guardian.py", description=__doc__.split("\n")[0])
    ap.add_argument("mode", choices=["scan", "whitebox", "blackbox", "attack", "mcp", "inject"])
    ap.add_argument("target")
    ap.add_argument("--authorized", action="store_true", help="I own / am authorized to test this local target")
    ap.add_argument("--cases", help="inject only: case file (default: built-in cases)")
    ap.add_argument("--repeat", type=int, help="inject only: runs per case, 1-10 (default 1)")
    ap.add_argument("--artifacts", metavar="DIR", help="inject only: keep masked answers and stderr tails here")
    a = ap.parse_args(argv)
    if a.mode != "inject" and (a.cases, a.repeat, a.artifacts) != (None, None, None):
        ap.error("--cases, --repeat and --artifacts work with inject only")
    fn = {"blackbox": blackbox, "attack": attack, "mcp": mcp}.get(a.mode, scan)
    if a.mode == "inject":
        import inject
        code, rep = inject.run(a.target, a.authorized, a.cases, 1 if a.repeat is None else a.repeat, a.artifacts, VERSION)
    else:
        code, rep = fn(a.target, a.authorized)
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
