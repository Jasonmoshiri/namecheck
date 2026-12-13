"""Everything that touches the network, behind one small class tests can replace.

Reference data (IANA's RDAP bootstrap and TLD list, the Public Suffix List and
the WHOIS server of each TLD) is cached on disk and refreshed when stale. If a
refresh fails, the stale copy is used rather than failing the check.
"""
from __future__ import annotations

import json
import os
import random
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__

USER_AGENT = f"namecheck/{__version__} (+https://github.com/Jasonmoshiri/namecheck)"

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
TLD_LIST_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
SUFFIX_LIST_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
IANA_WHOIS = "whois.iana.org"
DOH_URL = os.environ.get("NAMECHECK_DOH", "https://cloudflare-dns.com/dns-query")

DAY = 86400


@dataclass
class Response:
    status: int | None  # None: no answer at all (timeout, refused, DNS failure)
    body: bytes = b""
    headers: dict = field(default_factory=dict)
    error: str = ""

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8", "replace"))
        except ValueError:
            return None


class Net:
    """HTTP GET and WHOIS, with polite per-server limits. Swap it out in tests."""

    def __init__(self, timeout: float = 10.0, per_server: int = 4, whois_gap: float = 1.0):
        self.timeout = timeout
        self.per_server = per_server
        self.whois_gap = whois_gap
        self._locks: dict[str, threading.Semaphore] = {}
        self._last_whois: dict[str, float] = {}
        self._guard = threading.Lock()

    def _slot(self, server: str, size: int) -> threading.Semaphore:
        with self._guard:
            if server not in self._locks:
                self._locks[server] = threading.Semaphore(size)
            return self._locks[server]

    def get(self, url: str, accept: str = "*/*") -> Response:
        """GET with retries on 429 and 5xx (honouring Retry-After up to 10 s)."""
        host = re.sub(r"^\w+://([^/]+).*", r"\1", url)
        with self._slot(host, self.per_server):
            attempt = 0
            while True:
                r = self._get_once(url, accept)
                if (r.status is not None and r.status not in (429, 500, 502, 503, 504)) or attempt == 2:
                    return r
                wait = _retry_after(r.headers.get("retry-after")) or (1.5 * 2 ** attempt + random.random())
                time.sleep(min(wait, 10.0))
                attempt += 1

    def _get_once(self, url: str, accept: str) -> Response:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": accept})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return Response(resp.status, resp.read(), {k.lower(): v for k, v in resp.headers.items()})
        except urllib.error.HTTPError as e:
            body = b""
            try:
                body = e.read()
            except OSError:
                pass
            return Response(e.code, body, {k.lower(): v for k, v in (e.headers or {}).items()})
        except (urllib.error.URLError, OSError, ValueError) as e:
            return Response(None, error=str(getattr(e, "reason", e)))

    def whois(self, server: str, query: str) -> Response:
        """One WHOIS query on port 43, at most one at a time per server, spaced out."""
        with self._slot("whois:" + server, 1):
            with self._guard:
                gap = self._last_whois.get(server, 0) + self.whois_gap - time.monotonic()
            if gap > 0:
                time.sleep(gap)
            try:
                with socket.create_connection((server, 43), timeout=self.timeout) as s:
                    s.settimeout(self.timeout)
                    s.sendall((query + "\r\n").encode("ascii"))
                    chunks = []
                    while True:
                        b = s.recv(65536)
                        if not b:
                            break
                        chunks.append(b)
                        if sum(map(len, chunks)) > 1_000_000:
                            break
                return Response(200, b"".join(chunks))
            except OSError as e:
                return Response(None, error=str(e) or e.__class__.__name__)
            finally:
                with self._guard:
                    self._last_whois[server] = time.monotonic()


def _retry_after(value) -> float | None:
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        return None


# --------------------------------------------------------------------------
# reference data, cached on disk
# --------------------------------------------------------------------------

def cache_dir() -> Path:
    if os.environ.get("NAMECHECK_CACHE"):
        return Path(os.environ["NAMECHECK_CACHE"])
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "namecheck" / "Cache"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "namecheck"
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "namecheck"


class Store:
    """Files that change slowly: fetched when missing or stale, kept between runs."""

    def __init__(self, net: Net, folder: Path | None = None):
        self.net = net
        self.folder = folder or cache_dir()
        self._mem: dict[str, str] = {}
        self._lock = threading.Lock()

    def text(self, name: str, url: str, max_age: float) -> str:
        with self._lock:
            if name in self._mem:
                return self._mem[name]
            path = self.folder / name
            fresh = path.exists() and time.time() - path.stat().st_mtime < max_age
            if not fresh:
                r = self.net.get(url)
                if r.status == 200 and r.body:
                    text = r.body.decode("utf-8", "replace")
                    self._save(path, text)
                    self._mem[name] = text
                    return text
                if not path.exists():
                    raise LookupError(f"could not download {url} ({r.status or r.error}) and there is no saved copy")
            text = path.read_text(encoding="utf-8")
            self._mem[name] = text
            return text

    def _save(self, path: Path, text: str) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(text, encoding="utf-8")
            os.replace(tmp, path)
        except OSError:
            pass  # a read-only cache only costs a re-download

    def json_map(self, name: str) -> dict:
        path = self.folder / name
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def update_json_map(self, name: str, key: str, value) -> None:
        """Set one entry of a small JSON file, read and written under one lock."""
        with self._lock:
            data = self.json_map(name)
            data[key] = value
            self._save(self.folder / name, json.dumps(data, sort_keys=True, indent=0))

    # -- the files ------------------------------------------------------------
    def rdap_servers(self) -> dict[str, list[str]]:
        data = json.loads(self.text("rdap-dns.json", BOOTSTRAP_URL, DAY))
        out: dict[str, list[str]] = {}
        for tlds, urls in data.get("services", []):
            https = [u for u in urls if u.startswith("https://")] or urls
            for t in tlds:
                out[t.lower()] = https
        return out

    def tlds(self) -> set[str]:
        text = self.text("tlds.txt", TLD_LIST_URL, DAY)
        return {line.strip().lower() for line in text.splitlines() if line.strip() and not line.startswith("#")}

    def suffix_text(self) -> str:
        return self.text("public_suffix_list.dat", SUFFIX_LIST_URL, 7 * DAY)
