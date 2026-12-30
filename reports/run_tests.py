"""Regenerate reports/: unittest output + mutation checks (tests must FAIL on a broken runner/origin)."""
import os, pathlib, shutil, subprocess, sys, tempfile

here = pathlib.Path(__file__).resolve().parent.parent
FILES = ("runner.py", "origin.py", "test_runner.py", "test_origin.py")
out = []
r = subprocess.run([sys.executable, "-m", "unittest", "-v", "test_runner", "test_origin"], cwd=here,
                   capture_output=True, text=True)
out.append(f"## unittest (exit {r.returncode})\n{r.stderr}")
MUTANTS = {  # name -> (file, old, new)
    "allow localhost": ("runner.py", r'http://127\.0\.0\.1:', r'http://(?:127\.0\.0\.1|localhost):'),
    "skip authorization": ("runner.py", "if not authorized:", "if False:"),
    "frame-ancestors * passes": ("runner.py", "if fa and fa_weak:", "if False:"),
    "non-2xx evaluated": ("runner.py", "if not 200 <= status < 300:", "if False:"),
    "raw SameSite echoed": ("runner.py", '_SAMESITE.get(ss.lower(), "invalid")', "ss"),
    "rejected URL echoed": ("runner.py", '"(rejected; not echoed)"', "url"),
    "no body deadline": ("runner.py", "truncated = True\n                break", "pass"),
    "wb skip authorization": ("origin.py", "    if not authorized:\n        return 2", "    if False:\n        return 2"),
    "wb follow symlinks": ("origin.py", "if os.path.islink(p):", "if False:"),
    "wb symlink root ok": ("origin.py", "if stat.S_ISLNK(st.st_mode):", "if False:"),
    "wb no alias resolution": ("origin.py", "parts.append(al.get(node.id, node.id))", "parts.append(node.id)"),
    "wb empty root clean": ("origin.py", "    if not scanned:\n        return 4", "    if False:\n        return 4"),
    "wb partial is clean": ("origin.py", "    if partial:\n        return 3", "    if False:\n        return 3"),
    "wb no skip dirs": ("origin.py", "if x in SKIP_DIRS:", "if False:"),
    "wb source text in finding": ("origin.py", '"remediation": fix}', '"remediation": fix, "src": data.decode("latin-1")}'),
    "wb executes scanned code": ("origin.py", "            tree = ast.parse(data, filename=rel)",
                                 "            tree = ast.parse(data, filename=rel)\n"
                                 "            exec(compile(data, rel, 'exec'), {'__file__': path})"),
}
killed = 0
for name, (fn, old, new) in MUTANTS.items():
    src = (here / fn).read_text()
    assert src.count(old) == 1, name
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as d:
        for f in FILES:
            shutil.copy(here / f, d)
        (pathlib.Path(d) / fn).write_text(src.replace(old, new))
        m = subprocess.run([sys.executable, "-m", "unittest", "test_runner", "test_origin"], cwd=d,
                           capture_output=True, text=True, timeout=120)
        killed += bool(m.returncode)
        out.append(f"## mutant '{name}': tests exit {m.returncode} -> {'KILLED' if m.returncode else 'SURVIVED'}")
out.append(f"## mutants killed {killed}/{len(MUTANTS)}")
(here / "reports").mkdir(exist_ok=True)
(here / "reports" / "test-results.txt").write_text(f"python {sys.version.split()[0]}\n" + "\n".join(out) + "\n")
print("\n".join(out))
# v0.3 gate: guardian multi-tool tests + guardian mutants
g = subprocess.run([sys.executable, "-m", "unittest", "test_guardian"], cwd=here, capture_output=True, text=True)
gm = subprocess.run([sys.executable, str(here / "reports" / "mutants_guardian.py")], cwd=here, capture_output=True, text=True)
print(f"## guardian unittest exit {g.returncode}\n{g.stderr.strip().splitlines()[-3:]}\n## guardian mutants\n{gm.stdout}")
ok = r.returncode == 0 and killed == len(MUTANTS) and g.returncode == 0 and gm.returncode == 0
# dnscheck: offline self-test, then the self-test must fail on each broken copy
DNS_MUTANTS = {
    "dns timeout counts as block": ("            unknown = True\n", "            hit = True\n"),
    "dns unknown is no-filter": ("    if unknown:\n        return 3", "    if False:\n        return 3"),
    "dns no control lookup": ("        if is_block(ask(CONTROL)):", "        if False:"),
    "dns no baseline": ("if blocked and is_block(baseline(name)):", "if False:"),
    "dns 0.0.0.0 not a block": ("a.is_unspecified or ", ""),
    "dns block page ignored": (" or a in OPENDNS_BLOCK_PAGE", ""),
    "dns hit ignored": ("hit = hit or blocked", "hit = False"),
}
src = (here / "dnscheck.py").read_text()
d0 = subprocess.run([sys.executable, "dnscheck.py", "--selftest"], cwd=here, capture_output=True, text=True)
dns_killed = 0
for name, (old, new) in DNS_MUTANTS.items():
    assert src.count(old) == 1, name
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as d:
        (pathlib.Path(d) / "dnscheck.py").write_text(src.replace(old, new))
        m = subprocess.run([sys.executable, "dnscheck.py", "--selftest"], cwd=d, capture_output=True, text=True)
        dead = m.returncode == 1 and "selftest" in m.stdout  # a crash is not a kill
        dns_killed += dead
        print(f"## mutant '{name}': {'KILLED' if dead else 'SURVIVED'}")
print(f"## {d0.stdout.strip()}, mutants killed {dns_killed}/{len(DNS_MUTANTS)}")
ok = ok and d0.returncode == 0 and dns_killed == len(DNS_MUTANTS)
if sys.platform != "darwin":  # inject needs sandbox-exec
    print("## inject tests NOT RUN: macOS only")
else:
    for args in (["-m", "unittest", "test_inject"], ["reports/mutants_inject.py"], ["reports/accept_inject.py", "."]):
        i = subprocess.run([sys.executable, *args], cwd=here, capture_output=True, text=True)
        ok = ok and i.returncode == 0
        print(f"## {args[-1]} exit {i.returncode}\n{(i.stdout + i.stderr)[-2500:]}")
print(f"## GATE {'PASS' if ok else 'FAIL'}")
sys.exit(0 if ok else 1)
