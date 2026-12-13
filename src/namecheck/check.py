"""Deciding, for each name, what the registry's own records say.

The rule the whole module follows: a name is called `unregistered` only when
the registry's own service says so *and* that service has just shown it can
tell a known registered name from a made-up one. Anything less is `unknown`,
with the reason. A wrong "it's free" is the costly mistake; an honest
"couldn't confirm" is not.
"""
from __future__ import annotations

import random
import string
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from . import sources
from .names import InvalidName, Name, SuffixList, parse
from .net import DAY, Net, Store

REGISTERED, UNREGISTERED, UNKNOWN, INVALID = "registered", "unregistered", "unknown", "invalid"

DEFAULT_TLDS = ["com", "net", "org", "io", "ai", "dev", "app", "co"]


@dataclass
class Result:
    input: str
    domain: str | None
    status: str
    source: str = ""  # rdap, whois, dns
    server: str = ""
    registrar: str | None = None
    created: str | None = None
    expires: str | None = None
    registry_status: list[str] = field(default_factory=list)
    note: str = ""
    checked_at: str = ""

    def as_dict(self) -> dict:
        d = asdict(self)
        return {k: v for k, v in d.items() if v not in (None, "", [])} | {"status": self.status, "domain": self.domain}


@dataclass
class Trust:
    ok: bool
    why: str = ""


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def made_up_label() -> str:
    """A label nobody has registered: 18 random characters."""
    return "zq" + "".join(random.choices(string.ascii_lowercase + string.digits, k=16))


class Checker:
    def __init__(self, net: Net | None = None, store: Store | None = None, workers: int = 16, ttl: float = 300.0, retry_wait: float = 3.0):
        self.net = net or Net()
        self.retry_wait = retry_wait
        self.store = store or Store(self.net)
        self.workers = workers
        self.ttl = ttl
        self._results: dict[str, tuple[float, Result]] = {}
        self._trust: dict[str, Trust] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._guard = threading.Lock()
        self._suffixes: SuffixList | None = None
        self._tlds: set[str] | None = None
        self._rdap: dict[str, list[str]] | None = None

    # -- reference data -------------------------------------------------------
    def _ref(self):
        with self._guard:
            if self._suffixes is None:
                self._suffixes = SuffixList(self.store.suffix_text())
                self._tlds = self.store.tlds()
                self._rdap = self.store.rdap_servers()
        return self._suffixes, self._tlds, self._rdap

    def name(self, text: str) -> Name:
        suffixes, tlds, _ = self._ref()
        return parse(text, suffixes, tlds)

    # -- public ---------------------------------------------------------------
    def check(self, inputs: list[str]) -> list[Result]:
        """One result per input, in order. Inputs naming the same registrable name share one lookup."""
        parsed: list[Name | Result] = []
        for text in inputs:
            try:
                parsed.append(self.name(text))
            except InvalidName as e:
                parsed.append(Result(input=text, domain=None, status=INVALID, note=str(e), checked_at=_now()))
        todo = sorted({p.domain: p for p in parsed if isinstance(p, Name)}.values(), key=lambda n: n.domain)
        done: dict[str, Result] = {}
        if todo:
            with ThreadPoolExecutor(max_workers=max(1, min(self.workers, len(todo)))) as pool:
                for n, r in zip(todo, pool.map(self._cached, todo)):
                    done[n.domain] = r
        out = []
        for text, p in zip(inputs, parsed):
            if isinstance(p, Result):
                out.append(p)
                continue
            r = done[p.domain]
            note = "; ".join(x for x in (p.note, r.note) if x)
            out.append(Result(**{**asdict(r), "input": text, "note": note}))
        return out

    def check_name(self, label: str, tlds: list[str] | None = None) -> list[Result]:
        base = label.strip().lower().split(".")[0]
        return self.check([f"{base}.{t.strip().lstrip('.').lower()}" for t in (tlds or DEFAULT_TLDS) if t.strip()])

    def tld_info(self, tld: str) -> dict:
        _, tlds, rdap = self._ref()
        t = tld.strip().lstrip(".").lower()
        try:
            t = t.encode("idna").decode("ascii") if not t.isascii() else t
        except UnicodeError:
            pass
        info: dict = {"tld": t, "in_root_zone": t in tlds}
        if t not in tlds:
            info["note"] = f".{t} is not in the root zone: nothing can be registered under it"
            return info
        servers = rdap.get(t, [])
        info["rdap_server"] = servers[0] if servers else None
        if servers:
            trust = self._trust_rdap(servers[0], t)
            info["rdap_trusted"] = trust.ok
            if trust.why:
                info["rdap_check"] = trust.why
            info["method"] = "RDAP from the registry" + ("" if trust.ok else " (404s not trusted: " + trust.why + ")")
        else:
            server, err = self._whois_server(t)
            info["whois_server"] = server
            if server:
                trust = self._trust_whois(server, t)
                info["whois_trusted"] = trust.ok
                if trust.why:
                    info["whois_check"] = trust.why
                info["method"] = "no RDAP; the registry's WHOIS" + ("" if trust.ok else " (can't confirm free names: " + trust.why + ")")
            else:
                info["method"] = "no RDAP and no WHOIS; DNS can only show a name is taken" + (f" ({err})" if err else "")
        return info

    # -- one name ---------------------------------------------------------------
    def _cached(self, n: Name) -> Result:
        hit = self._results.get(n.domain)
        if hit and time.monotonic() - hit[0] < self.ttl:
            return hit[1]
        r = self._check(n)
        r.checked_at = _now()
        if r.status != UNKNOWN:
            self._results[n.domain] = (time.monotonic(), r)
        return r

    def _check(self, n: Name) -> Result:
        _, _, rdap = self._ref()
        base = Result(input=n.typed, domain=n.domain, status=UNKNOWN)
        servers = rdap.get(n.tld, [])
        if servers:
            return self._by_rdap(n, servers[0], base)
        return self._by_whois(n, base)

    def _by_rdap(self, n: Name, server: str, base: Result) -> Result:
        r = sources.rdap_query(self.net, server, n.domain)
        base.source, base.server = "rdap", server
        if r.status == 200:
            rec = sources.rdap_record(r)
            return _with(base, REGISTERED, rec)
        if r.status == 404:
            trust = self._trust_rdap(server, n.tld)
            if trust.ok:
                base.status = UNREGISTERED
                base.note = f"the .{n.tld} registry has no record of it"
                return base
            base.note = f"the registry's RDAP server said 404, but it failed a test against known names ({trust.why}), so that isn't trusted"
        else:
            base.note = f"the registry's RDAP server did not answer ({_why(r)})"
        return self._dns_fallback(n, base)

    def _by_whois(self, n: Name, base: Result) -> Result:
        # DNS first: a delegated name is certainly registered, and it spares the
        # registry's WHOIS, which is slow and rate-limited.
        if sources.dns_delegated(self.net, n.domain) == "delegated" and self._trust_dns(n.tld).ok:
            base.status, base.source, base.server = REGISTERED, "dns", "DNS"
            base.note = f".{n.tld} has no RDAP; the name is in DNS, so it is registered"
            return base
        server, err = self._whois_server(n.tld)
        if not server:
            base.note = f".{n.tld} has no RDAP and no WHOIS server" + (f" ({err})" if err else "") + "; it is not in DNS, which does not mean it is free"
            return base
        base.source, base.server = "whois", server
        r, text, verdict = self._ask_whois(server, n.domain)
        if r.status is None:
            base.note = f".{n.tld} has no RDAP and its WHOIS server did not answer ({r.error})"
            return base
        if verdict == "found":
            return _with(base, REGISTERED, sources.whois_fields(text))
        if verdict == "not_found":
            trust = self._trust_whois(server, n.tld)
            if trust.ok:
                base.status = UNREGISTERED
                base.note = f".{n.tld} has no RDAP; the registry's WHOIS has no record of it"
                return base
            base.note = f"the registry's WHOIS said no record, but its replies failed a test against known names ({trust.why})"
            return base
        base.note = "the registry's WHOIS refused the query (rate limit)" if verdict == "refused" else "the registry's WHOIS reply could not be read"
        return base

    def _ask_whois(self, server: str, domain: str):
        """(response, text, verdict), with one patient retry: WHOIS servers refuse bursts."""
        for attempt in range(2):
            r = self.net.whois(server, domain)
            text = r.body.decode("utf-8", "replace") if r.status else ""
            verdict = sources.whois_read(text) if r.status else "no answer"
            if verdict not in ("refused", "no answer") or attempt:
                return r, text, verdict
            time.sleep(self.retry_wait)

    def _dns_fallback(self, n: Name, base: Result) -> Result:
        if sources.dns_delegated(self.net, n.domain) == "delegated" and self._trust_dns(n.tld).ok:
            base.status, base.source, base.server = REGISTERED, "dns", "DNS"
            base.note += "; the name is in DNS, so it is registered"
        return base

    # -- testing a source before believing it -----------------------------------
    def _once(self, key: str, test) -> Trust:
        with self._guard:
            if key in self._trust:
                return self._trust[key]
            lock = self._locks.setdefault(key, threading.Lock())
        with lock:
            if key in self._trust:
                return self._trust[key]
            saved = self.store.json_map("trust.json").get(key)
            if saved and time.time() - saved.get("at", 0) < (DAY if saved.get("ok") else 3600):
                t = Trust(saved["ok"], saved.get("why", ""))
            else:
                t = test()
                self.store.update_json_map("trust.json", key, {"ok": t.ok, "why": t.why, "at": time.time()})
            with self._guard:
                self._trust[key] = t
            return t

    def _trust_rdap(self, server: str, tld: str) -> Trust:
        def test() -> Trust:
            fake = f"{made_up_label()}.{tld}"
            r = sources.rdap_query(self.net, server, fake)
            if r.status != 404:
                return Trust(False, f"a made-up name, {fake}, got {_why(r)} instead of 404")
            for known in _anchors(tld):
                r = sources.rdap_query(self.net, server, known)
                if r.status == 200:
                    return Trust(True)
            return Trust(False, f"no known registered name ({', '.join(_anchors(tld))}) was found, so its 404s can't be told apart from failures")

        return self._once(f"rdap|{server}|{tld}", test)

    def _trust_whois(self, server: str, tld: str) -> Trust:
        def test() -> Trust:
            fake = f"{made_up_label()}.{tld}"
            got = self._ask_whois(server, fake)[2]
            if got != "not_found":
                return Trust(False, f"a made-up name, {fake}, read as '{got}'")
            for known in _anchors(tld):
                if self._ask_whois(server, known)[2] == "found":
                    return Trust(True)
            return Trust(False, f"no known registered name ({', '.join(_anchors(tld))}) read as registered")

        return self._once(f"whois|{server}|{tld}", test)

    def _trust_dns(self, tld: str) -> Trust:
        def test() -> Trust:
            fake = f"{made_up_label()}.{tld}"
            got = sources.dns_delegated(self.net, fake)
            if got == "delegated":
                return Trust(False, f".{tld} answers for every name (wildcard DNS), so an answer proves nothing")
            if got == "error":
                return Trust(False, "the DNS resolver did not answer")
            return Trust(True)

        return self._once(f"dns|{tld}", test)

    def _whois_server(self, tld: str) -> tuple[str | None, str]:
        known = self.store.json_map("whois-servers.json")
        hit = known.get(tld)
        if hit and time.time() - hit.get("at", 0) < 30 * DAY:
            return hit.get("server") or None, ""
        server, err = sources.whois_server_for(self.net, tld)
        if not err:
            self.store.update_json_map("whois-servers.json", tld, {"server": server or "", "at": time.time()})
        return server, err


def _anchors(tld: str) -> list[str]:
    """Names that are registered in nearly every TLD: the registry's own `nic.` name, then Google's."""
    special = {"com": ["example.com"], "net": ["example.net"], "org": ["example.org"]}
    return special.get(tld, []) + [f"nic.{tld}", f"google.{tld}"]


def _with(base: Result, status: str, rec: sources.Record) -> Result:
    base.status = status
    base.registrar, base.created, base.expires = rec.registrar, rec.created, rec.expires
    base.registry_status = rec.registry_status
    return base


def _why(r) -> str:
    if r.status is None:
        return r.error or "no answer"
    return f"HTTP {r.status}"
