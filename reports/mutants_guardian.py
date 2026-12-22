"""Mutation check for guardian.py: each mutant must make test_guardian fail (KILLED)."""
import os, shutil, subprocess, sys, tempfile
SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MUTANTS = [
    ("traversal never flagged", 'leak = st == 200 and', 'leak = False and'),
    ("cors never flagged", 'bad = acao in ("*", "https://guardian-cors-probe.invalid")', 'bad = False'),
    ("gitleaks findings dropped", 'fs.append({"path": path,', 'None and fs.append({"path": path,'),
    ("semgrep error reported clean", 'return {"status": "error", "reason": "rules missing', 'return {"status": "ok", "reason": "rules missing'),
    ("open-setup never flagged", 'if k:\n                hits.append', 'if False:\n                hits.append'),
    ("bind exposure never flagged", 'return any(not (h.startswith("127.")', 'return False and any(not (h.startswith("127.")'),
    ("custom rules not loaded", '+ \\\n        [os.path.join(HERE, "rules", "guardian-custom.yml")]', ''),
    ("test-file secrets not downgraded", 'test = bool(TESTFILE.search(path))', 'test = False'),
    # (no mutant removes the loopback gate: that mutant would send real traffic to a remote host)
    ("attack --authorized gate removed", 'return 2, {**base, "error": "refused: --authorized not given (no request sent)"}', 'pass'),
    ("attack findings dropped", "fs.append({\"rule\": r.get(\"template-id\")", "None and fs.append({\"rule\": r.get(\"template-id\")"),
    ("secret value leaked (redact off + Secret echoed)", '"--redact", ', ''),
    ("attack follows redirects off target", '"-dr"]', ']'),
    ("attack network jail off", "_run(jail + cmd,", "_run(cmd,"),
    ("attack reachability precheck off", '"--noproxy", "*", url], timeout=20)[0] != 0:', '"--noproxy", "*", url], timeout=20)[0] == -999:'),
    ("attack failed requests reported clean", "if not sent or errors > max(sent * 0.05, 1):", "if False:"),
    ("mcp --authorized gate removed", 'return 2, {**base, "error": "refused: --authorized not given (no MCP request sent)"}', 'pass'),
    ("mcp write-name detection off", 'if _mcp_write_name(t.get("name")) or _mcp_write_hint(t)]', 'if _mcp_write_hint(t)]'),
    ("mcp annotation detection off", 'if _mcp_write_name(t.get("name")) or _mcp_write_hint(t)]', 'if _mcp_write_name(t.get("name"))]'),
    ("mcp poisoning detection off", 'poisoned = [_mcp_label(t) for t in tools if _mcp_poisoned(t)]', 'poisoned = []'),
    ("mcp korean phrases removed", 'return bool(_MCP_POISON_EN.search(text) or _MCP_POISON_KO.search(text))', 'return bool(_MCP_POISON_EN.search(text))'),
    ("mcp description text echoed into report", '"detail": f"{len(poisoned)} tool(s) carry',
     '"detail": str([t.get("description") for t in tools]) + f"{len(poisoned)} tool(s) carry'),
    ("mcp unsafe tool name echoed into report", 'return n if isinstance(n, str) and _MCP_NAME.fullmatch(n) else "(invalid-name)"', 'return str(n)'),
    ("mcp pagination ignored", 'cursor = res.get("nextCursor")', 'cursor = None'),
    ("mcp page limit removed", 'for _page in range(MCP_MAX_PAGES):', 'for _page in range(MCP_MAX_PAGES * 3):'),
    ("mcp SSE not parsed", 'if h.get("content-type", "").lower().startswith("text/event-stream"):', 'if False:'),
    ("mcp 401 treated as non-auth", 'if st in (401, 403):', 'if False:'),
    ("mcp tools/call sent", '    if method not in MCP_METHODS:\n        raise ValueError("method not in the read-only allowlist")\n',
     '    if method == "tools/list" and "tools/call" not in sent:\n        _mcp_rpc(port, path, sent, "tools/call", {"name": "x", "arguments": {}}, session, ver)\n'),
]
EXTRA = {"secret value leaked (redact off + Secret echoed)":
         ('"message": ("in a test/fixture file', '"message": r.get("Secret") or ("in a test/fixture file')}
killed = 0
for name, a, b in MUTANTS:
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as t:
        for f in ("guardian.py", "origin.py", "runner.py", "test_guardian.py"):
            shutil.copy(os.path.join(SRC, f), t)
        os.symlink(os.path.join(SRC, "rules"), os.path.join(t, "rules"))
        os.symlink(os.path.join(SRC, "fixtures"), os.path.join(t, "fixtures"))
        p = os.path.join(t, "guardian.py")
        s = open(p).read()
        assert a in s, f"mutation anchor missing: {name}"
        s = s.replace(a, b, 1)
        if name in EXTRA:
            assert EXTRA[name][0] in s
            s = s.replace(*EXTRA[name], 1)
        open(p, "w").write(s)
        rc = subprocess.run([sys.executable, "-m", "unittest", "test_guardian"], cwd=t, capture_output=True).returncode
        ok = rc != 0
        killed += ok
        print(("KILLED  " if ok else "SURVIVED"), name)
print(f"{killed}/{len(MUTANTS)} killed")
sys.exit(0 if killed == len(MUTANTS) else 1)
