#!/usr/bin/env python3
"""Does this computer's DNS (or --server IP) block known-malicious domains? Changes no settings.

It only looks names up and never connects to the sites. The probe names are the test domains that
DNS filter vendors publish. A blocked probe is looked up once more at an unfiltered resolver
(1.1.1.1) to make sure the test domain still exists.
Exit codes: 0 filter confirmed / 1 no filter seen / 2 bad argument / 3 could not tell
"""
import argparse, ipaddress, re, socket, subprocess, sys

CONTROL = "example.com"
BASELINE = "1.1.1.1"
# Each vendor blocks its own test domain, so one blocked probe is enough.
PROBES = [("Quad9", "isitblocked.org"), ("Cloudflare 1.1.1.2", "malware.testcategory.com"),
          ("OpenDNS / Umbrella", "internetbadguys.com")]
OPENDNS_BLOCK_PAGE = ipaddress.ip_network("146.112.61.0/24")


class Unknown(Exception):
    """Timeout or server error. Must never count as 'blocked'."""


def is_block(ips):
    """No address, a null/loopback address, or the OpenDNS block page."""
    addrs = [ipaddress.ip_address(i) for i in ips]
    return all(a.is_unspecified or a.is_loopback or a in OPENDNS_BLOCK_PAGE for a in addrs)


def ask_system(name):
    # The OS resolver, not dig: dig ignores encrypted-DNS profiles on macOS.
    try:
        return {a[4][0] for a in socket.getaddrinfo(name, 443, socket.AF_INET)}
    except socket.gaierror as e:
        if e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)):
            return set()
        raise Unknown(str(e))


def ask_server(ip):
    def ask(name):
        try:
            out = subprocess.run(["dig", "@" + ip, name, "A", "+time=3", "+tries=2"],
                                 capture_output=True, text=True, timeout=15).stdout
        except (OSError, subprocess.TimeoutExpired) as e:
            raise Unknown("dig: " + type(e).__name__)
        status = re.search(r"status: (\w+)", out)
        if not status or status.group(1) not in ("NOERROR", "NXDOMAIN"):
            raise Unknown(status.group(1) if status else "no reply")
        return set(re.findall(r"\sIN\s+A\s+([\d.]+)", out))
    return ask


def check(ask, baseline):
    """Return (exit code, report lines)."""
    try:
        if is_block(ask(CONTROL)):
            return 3, ["result: could not tell - a normal domain does not resolve"]
    except Unknown as e:
        return 3, ["result: could not tell - normal lookup failed (%s)" % e]
    lines, hit, unknown = [], False, False
    for vendor, name in PROBES:
        try:
            blocked = is_block(ask(name))
            if blocked and is_block(baseline(name)):
                raise Unknown("the test domain may be gone")
        except Unknown as e:
            unknown = True
            lines.append("%s test (%s): could not tell (%s)" % (vendor, name, e))
            continue
        hit = hit or blocked
        lines.append("%s test (%s): %s" % (vendor, name, "blocked" if blocked else "not blocked"))
    if hit:
        return 0, lines + ["result: DNS filter confirmed"]
    if unknown:
        return 3, lines + ["result: could not tell"]
    return 1, lines + ["result: no DNS filter seen (some filters do not block these test domains)"]


def selftest():
    real = {CONTROL: {"104.20.23.154"}, "isitblocked.org": {"74.208.236.124"},
            "malware.testcategory.com": {"104.18.4.35"}, "internetbadguys.com": {"146.112.59.12"}}

    def fake(changes=()):
        table = dict(real, **dict(changes))

        def ask(name):
            if table[name] is None:
                raise Unknown("timeout")
            return table[name]
        return ask
    q9, cf, od = (name for _, name in PROBES)
    plain = fake()
    cases = [
        ("no filter", plain, plain, 1),
        ("Quad9: no address", fake({q9: set()}), plain, 0),
        ("Cloudflare: 0.0.0.0", fake({cf: {"0.0.0.0"}}), plain, 0),
        ("OpenDNS: block page", fake({od: {"146.112.61.108"}}), plain, 0),
        ("offline", fake({n: set() for n in real}), plain, 3),
        ("everything answers 0.0.0.0", fake({n: {"0.0.0.0"} for n in real}), plain, 3),
        ("timeout is not a block", fake({q9: None}), plain, 3),
        ("test domain gone", fake({q9: set()}), fake({q9: set()}), 3),
        ("baseline unreachable", fake({q9: set()}), fake({q9: None}), 3),
    ]
    results = [(name, check(ask, base)[0], want) for name, ask, base, want in cases]
    bad = [r for r in results if r[1] != r[2]]
    print("dnscheck selftest %d/%d" % (len(cases) - len(bad), len(cases)), bad or "PASS")
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--server", help="IP of a DNS server to try before switching to it (needs dig)")
    ap.add_argument("--selftest", action="store_true", help="check the decision logic without any network")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.server:
        try:
            ipaddress.ip_address(a.server)
        except ValueError:
            ap.error("--server takes an IP address")
    code, lines = check(ask_server(a.server) if a.server else ask_system, ask_server(BASELINE))
    print("target: %s" % (a.server or "this computer's current DNS"))
    print("\n".join(lines))
    return code


if __name__ == "__main__":
    sys.exit(main())
