"""The trap set: names where the usual shortcuts give the wrong answer.

    python eval/traps.py build     # find names for each category, write eval/data/traps.json
    python eval/traps.py run       # score every method on that set, live, write eval/results/

Truth is the registry's own record: its RDAP server as named in IANA's
bootstrap file, or for TLDs without RDAP its WHOIS server as named by IANA.
namecheck reads those same records, so its row shows that it reads them
correctly; the point of the table is how often the shortcuts disagree.

Methods compared:
- dns:       "the name exists in DNS -> taken; NXDOMAIN -> free". What most
             quick checkers do, in its most generous form.
- rdap.org:  "ask https://rdap.org/domain/NAME; 200 -> taken, 404 -> free". The
             common RDAP shortcut: it redirects to the registry when there is one.
- namecheck: this project.
"""
from __future__ import annotations

import argparse
import json
import random
import string
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "src"))

from namecheck import sources  # noqa: E402
from namecheck.check import Checker  # noqa: E402
from namecheck.net import Net, Store  # noqa: E402

DATA = ROOT / "data" / "traps.json"
RESULTS = ROOT / "results"

TAKEN, FREE, INVALID, NO_ANSWER = "taken", "free", "invalid", "no answer"

CATEGORIES = {
    "taken": "registered and in use",
    "taken-undelegated": "registered, but not in DNS at all",
    "taken-no-rdap": "registered, in a TLD with no RDAP server",
    "subdomain": "a subdomain of a registered name",
    "free": "unregistered, in a TLD with RDAP",
    "free-no-rdap": "unregistered, in a TLD without RDAP",
    "not-a-tld": "under a TLD that doesn't exist",
}

WELL_KNOWN = ["google.com", "github.com", "wikipedia.org", "python.org", "mozilla.org", "cloudflare.net", "stripe.com", "openai.com",
              "anthropic.com", "google.ai", "web.dev", "android.app", "w3.org", "debian.org", "apache.org"]
NO_RDAP = ["google.io", "github.io", "google.co", "google.me", "google.us", "google.de", "google.eu", "google.sh", "google.gg", "google.ac"]
SUBDOMAINS = ["www.google.com", "docs.github.com", "en.wikipedia.org", "api.stripe.com", "mail.python.org", "developer.mozilla.org",
              "status.openai.com", "docs.anthropic.com", "www.cloudflare.net", "blog.google.ai"]
FREE_TLDS = ["com", "net", "org", "ai", "dev", "app", "xyz"]
FREE_NO_RDAP_TLDS = ["io", "co", "me", "us", "de", "eu", "sh", "gg", "ac", "io"]
NOT_TLDS = ["acme.crypto", "acme.web3", "acme.eth", "shop.internal", "app.local", "acme.bitcoin"]


# --------------------------------------------------------------------------
# truth and the two shortcuts
# --------------------------------------------------------------------------

class Truth:
    """The registry's own record, read directly, with no shortcuts and no fallbacks."""

    def __init__(self, net: Net, store: Store):
        self.net = net
        self.rdap = store.rdap_servers()
        self.tlds = store.tlds()
        self.checker = Checker(net=net, store=store)

    def __call__(self, name: str) -> tuple[str, str]:
        tld = name.rsplit(".", 1)[-1]
        if tld not in self.tlds:
            return INVALID, f".{tld} is not in the root zone"
        domain = self.checker.name(name).domain  # a subdomain's truth is its registrable name's
        if tld in self.rdap:
            r = sources.rdap_query(self.net, self.rdap[tld][0], domain)
            if r.status == 200:
                return TAKEN, f"registry RDAP 200 for {domain}"
            if r.status == 404:
                return FREE, f"registry RDAP 404 for {domain}"
            return NO_ANSWER, f"registry RDAP {r.status or r.error}"
        server, err = self.checker._whois_server(tld)
        if not server:
            return NO_ANSWER, err or "no WHOIS server"
        r = self.net.whois(server, domain)
        read = sources.whois_read(r.body.decode("utf-8", "replace")) if r.status else "no answer"
        return {"found": TAKEN, "not_found": FREE}.get(read, NO_ANSWER), f"registry WHOIS {server}: {read}"


def by_dns(net: Net, name: str) -> str:
    r = net.get(f"https://cloudflare-dns.com/dns-query?name={quote(name)}&type=NS", accept="application/dns-json")
    data = r.json() if r.status == 200 else None
    if not isinstance(data, dict) or data.get("Status") not in (0, 3):
        return NO_ANSWER
    return FREE if data["Status"] == 3 else TAKEN


def by_rdap_org(net: Net, name: str) -> str:
    """One name at a time, at the pace rdap.org allows (it answers 429 to bursts)."""
    for _ in range(6):
        r = net._get_once(f"https://rdap.org/domain/{quote(name)}", "application/rdap+json")
        if r.status == 429:
            time.sleep(float(r.headers.get("retry-after") or 10) + 0.5)
            continue
        time.sleep(2.0)
        return {200: TAKEN, 404: FREE}.get(r.status, NO_ANSWER)
    return NO_ANSWER


def by_namecheck(checker: Checker, names: list[str]) -> list[str]:
    m = {"registered": TAKEN, "unregistered": FREE, "invalid": INVALID, "unknown": NO_ANSWER}
    return [m[r.status] for r in checker.check(names)]


# --------------------------------------------------------------------------
# build
# --------------------------------------------------------------------------

def made_up(rng: random.Random) -> str:
    return "".join(rng.choices(string.ascii_lowercase, k=3)) + "".join(rng.choices(string.ascii_lowercase + string.digits, k=9))


def build(args) -> None:
    rng = random.Random(args.seed)
    net = Net(per_server=8)
    store = Store(net)
    truth = Truth(net, store)
    cases: list[dict] = []
    add = lambda names, cat: cases.extend({"name": n, "category": cat} for n in names)  # noqa: E731
    add(WELL_KNOWN, "taken")
    add(NO_RDAP, "taken-no-rdap")
    add(SUBDOMAINS, "subdomain")
    add([f"{made_up(rng)}.{t}" for t in FREE_TLDS for _ in range(2)][:14], "free")
    add([f"{made_up(rng)}.{t}" for t in FREE_NO_RDAP_TLDS], "free-no-rdap")
    add(NOT_TLDS, "not-a-tld")

    # registered but not in DNS at all (NXDOMAIN): four-letter .com names the registry still holds
    found: list[str] = []
    tried = 0
    print("looking for registered names that are not in DNS...", file=sys.stderr)
    with ThreadPoolExecutor(8) as pool:
        while len(found) < args.undelegated and tried < 4000:
            batch = ["".join(rng.choices(string.ascii_lowercase, k=4)) + ".com" for _ in range(64)]
            tried += len(batch)
            nx = [n for n, d in zip(batch, pool.map(lambda n: sources.dns_delegated(net, n), batch)) if d == "absent"]
            for n, (t, _) in zip(nx, pool.map(truth, nx)):
                if t == TAKEN and len(found) < args.undelegated:
                    found.append(n)
            print(f"  tried {tried}, found {len(found)}", file=sys.stderr)
    add(found, "taken-undelegated")
    DATA.parent.mkdir(parents=True, exist_ok=True)
    DATA.write_text(json.dumps({"built": _now(), "seed": args.seed, "cases": cases}, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {len(cases)} names to {DATA.relative_to(ROOT.parent)}")


# --------------------------------------------------------------------------
# run
# --------------------------------------------------------------------------

def run(args) -> None:
    data = json.loads(DATA.read_text(encoding="utf-8"))
    cases = data["cases"]
    names = [c["name"] for c in cases]
    net = Net(per_server=4)
    store = Store(net)
    truth = Truth(net, store)
    checker = Checker(net=net, store=store)
    print(f"scoring {len(names)} names...", file=sys.stderr)
    t0 = time.time()
    nc = by_namecheck(checker, names)
    time.sleep(15)  # let the WHOIS servers forget namecheck's queries before truth asks again
    with ThreadPoolExecutor(4) as pool:
        truths = list(pool.map(truth, names))
        dns = list(pool.map(lambda n: by_dns(net, n), names))
    rdap_org = [by_rdap_org(net, n) for n in names]
    rows = []
    for c, (t, why), d, ro, n in zip(cases, truths, dns, rdap_org, nc):
        rows.append({**c, "truth": t, "truth_from": why, "dns": d, "rdap.org": ro, "namecheck": n})
    out = {"run": _now(), "seconds": round(time.time() - t0, 1), "set_built": data["built"], "rows": rows}
    RESULTS.mkdir(exist_ok=True)
    path = RESULTS / f"traps-{out['run'][:10]}.json"
    path.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(report(rows))
    print(f"\nsaved {path.relative_to(ROOT.parent)}", file=sys.stderr)


def score(rows: list[dict], method: str) -> dict:
    rows = [r for r in rows if r["truth"] != NO_ANSWER]
    right = sum(r[method] == r["truth"] for r in rows)
    false_free = sum(r[method] == FREE and r["truth"] != FREE for r in rows)
    false_taken = sum(r[method] == TAKEN and r["truth"] != TAKEN for r in rows)
    silent = sum(r[method] == NO_ANSWER for r in rows)
    return {"n": len(rows), "right": right, "false_free": false_free, "false_taken": false_taken, "no_answer": silent}


def report(rows: list[dict]) -> str:
    methods = ["dns", "rdap.org", "namecheck"]
    usable = [r for r in rows if r["truth"] != NO_ANSWER]
    lines = ["| method | right | says free, but it isn't | says taken, but it's free | no answer |", "|---|---:|---:|---:|---:|"]
    for m in methods:
        s = score(rows, m)
        lines.append(f"| {m} | {s['right']} / {s['n']} | {s['false_free']} | {s['false_taken']} | {s['no_answer']} |")
    lines += ["", "| category | names | " + " | ".join(methods) + " |", "|---|---:|" + "---:|" * len(methods)]
    for cat, label in CATEGORIES.items():
        rs = [r for r in usable if r["category"] == cat]
        if not rs:
            continue
        cells = [f"{sum(r[m] == r['truth'] for r in rs)} / {len(rs)}" for m in methods]
        lines.append(f"| {label} | {len(rs)} | " + " | ".join(cells) + " |")
    dropped = len(rows) - len(usable)
    if dropped:
        lines.append(f"\n{dropped} name(s) left out: the registry itself did not answer, so there is no truth to score against.")
    return "\n".join(lines)


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def main() -> None:
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--seed", type=int, default=2026)
    b.add_argument("--undelegated", type=int, default=12)
    sub.add_parser("run")
    sub.add_parser("report").add_argument("file")
    a = p.parse_args()
    if a.cmd == "build":
        build(a)
    elif a.cmd == "run":
        run(a)
    else:
        print(report(json.loads(Path(a.file).read_text(encoding="utf-8"))["rows"]))


if __name__ == "__main__":
    main()
