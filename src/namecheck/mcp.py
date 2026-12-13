"""A Model Context Protocol server on stdio, with only the standard library.

Messages are JSON-RPC 2.0, one per line. stdout carries nothing but protocol
messages; anything for people goes to stderr. Tool calls run on their own
threads, so a slow registry never blocks `ping` or a second call.
"""
from __future__ import annotations

import json
import sys
import threading
import traceback

from . import __version__
from .check import DEFAULT_TLDS, REGISTERED, UNKNOWN, UNREGISTERED, Checker, Result

VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
MAX_NAMES = 50

INSTRUCTIONS = (
    "namecheck answers from the domain registries' own records. Call it before you tell anyone a domain name "
    "is free, and before you suggest names to register: models guess wrong about this most of the time. "
    "Only status 'unregistered' means the registry has no record; even then the registry may still reserve "
    "the name or price it as premium, so say 'unregistered', not 'yours for the standard price'. 'unknown' "
    "means it could not be confirmed either way: say so instead of guessing."
)

_RESULT_SCHEMA = {
    "type": "object",
    "properties": {
        "input": {"type": "string", "description": "the text that was asked about"},
        "domain": {"type": ["string", "null"], "description": "the registrable name that was checked, in ASCII"},
        "status": {"type": "string", "enum": ["registered", "unregistered", "unknown", "invalid"]},
        "source": {"type": "string", "description": "rdap, whois or dns"},
        "server": {"type": "string"},
        "registrar": {"type": "string"},
        "created": {"type": "string"},
        "expires": {"type": "string"},
        "registry_status": {"type": "array", "items": {"type": "string"}},
        "note": {"type": "string", "description": "why, in plain words"},
        "checked_at": {"type": "string"},
    },
    "required": ["input", "domain", "status"],
}
_RESULTS = {"type": "object", "properties": {"results": {"type": "array", "items": _RESULT_SCHEMA}}, "required": ["results"]}
_READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True}

TOOLS = [
    {
        "name": "check_domains",
        "title": "Check domain names",
        "description": (
            "Whether each domain name is registered, from the registry's own RDAP or WHOIS. Status is "
            "'registered', 'unregistered' (the registry has no record), 'unknown' (could not be confirmed; do not "
            "guess) or 'invalid' (not a name that can exist). Subdomains and URLs are reduced to the name a "
            f"registry holds. Up to {MAX_NAMES} names per call."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"domains": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": MAX_NAMES,
                                       "description": "domain names, such as example.com"}},
            "required": ["domains"],
            "additionalProperties": False,
        },
        "outputSchema": _RESULTS,
        "annotations": {"title": "Check domain names", **_READ_ONLY},
    },
    {
        "name": "check_name",
        "title": "Check one name across TLDs",
        "description": (
            "Check one name (such as 'acme') under several top-level domains at once. Without tlds it checks "
            + ", ".join("." + t for t in DEFAULT_TLDS) + ". Same statuses as check_domains."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "the name without a TLD, such as acme"},
                "tlds": {"type": "array", "items": {"type": "string"}, "maxItems": MAX_NAMES, "description": "TLDs such as com, io, de"},
            },
            "required": ["name"],
            "additionalProperties": False,
        },
        "outputSchema": _RESULTS,
        "annotations": {"title": "Check one name across TLDs", **_READ_ONLY},
    },
    {
        "name": "tld_info",
        "title": "How a TLD is checked",
        "description": "Which registry service answers for a top-level domain (RDAP, WHOIS or neither) and whether it passed namecheck's test against known names.",
        "inputSchema": {
            "type": "object",
            "properties": {"tld": {"type": "string", "description": "a top-level domain, such as io"}},
            "required": ["tld"],
            "additionalProperties": False,
        },
        "annotations": {"title": "How a TLD is checked", **_READ_ONLY},
    },
]


def summary(results: list[Result]) -> str:
    """One line per name, for clients that only show text."""
    lines = []
    for r in results:
        name = r.domain or r.input
        extra = []
        if r.registrar:
            extra.append(f"registrar {r.registrar}")
        if r.expires:
            extra.append(f"expires {r.expires[:10]}")
        if r.note:
            extra.append(r.note)
        lines.append(f"{name}: {r.status.upper()}" + (f" ({'; '.join(extra)})" if extra else ""))
    counts = {s: sum(r.status == s for r in results) for s in (REGISTERED, UNREGISTERED, UNKNOWN)}
    if len(results) > 1:
        lines.append(f"{counts[UNREGISTERED]} unregistered, {counts[REGISTERED]} registered, {counts[UNKNOWN]} unknown.")
    return "\n".join(lines)


class Server:
    def __init__(self, checker: Checker | None = None, out=None, inp=None):
        self.checker = checker or Checker()
        self.out = out or sys.stdout
        self.inp = inp or sys.stdin
        self.version = VERSIONS[0]
        self._write = threading.Lock()
        self._threads: list[threading.Thread] = []

    # -- transport ---------------------------------------------------------------
    def send(self, msg: dict | list) -> None:
        line = json.dumps(msg, ensure_ascii=False, separators=(",", ":"))
        with self._write:
            self.out.write(line + "\n")
            self.out.flush()

    def serve(self) -> None:
        for line in self.inp:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                self.send(_error(None, -32700, "parse error: not JSON"))
                continue
            if isinstance(msg, list):  # a batch (2025-03-26): answered together
                if not msg:
                    self.send(_error(None, -32600, "empty batch"))
                    continue
                replies = [r for r in (self.handle(m) for m in msg) if r is not None]
                if replies:
                    self.send(replies)
                continue
            if isinstance(msg, dict) and msg.get("method") == "tools/call" and "id" in msg:
                t = threading.Thread(target=lambda m=msg: self._reply(m), daemon=True)
                t.start()
                self._threads.append(t)
                continue
            self._reply(msg)
        for t in self._threads:
            t.join(timeout=60)

    def _reply(self, msg) -> None:
        r = self.handle(msg)
        if r is not None:
            self.send(r)

    # -- protocol ----------------------------------------------------------------
    def handle(self, msg) -> dict | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return _error(msg.get("id") if isinstance(msg, dict) else None, -32600, "invalid request: not JSON-RPC 2.0")
        method, mid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
        if "id" not in msg:  # a notification: never answered
            return None
        if not isinstance(method, str):
            return None if "result" in msg or "error" in msg else _error(mid, -32600, "invalid request: no method")
        try:
            if method == "initialize":
                return _ok(mid, self.initialize(params))
            if method == "ping":
                return _ok(mid, {})
            if method == "tools/list":
                return _ok(mid, {"tools": self.tools()})
            if method == "tools/call":
                return self.call(mid, params)
            if method in ("resources/list", "prompts/list"):
                return _ok(mid, {method.split("/")[0]: []})
            return _error(mid, -32601, f"method not found: {method}")
        except Exception as e:  # noqa: BLE001 - one bad request must not end the session
            print(traceback.format_exc(), file=sys.stderr)
            return _error(mid, -32603, f"internal error: {e}")

    def initialize(self, params: dict) -> dict:
        asked = params.get("protocolVersion")
        self.version = asked if asked in VERSIONS else VERSIONS[0]
        return {
            "protocolVersion": self.version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "namecheck", "title": "namecheck", "version": __version__},
            "instructions": INSTRUCTIONS,
        }

    def _structured(self) -> bool:
        return self.version >= "2025-06-18"

    def tools(self) -> list[dict]:
        if self._structured():
            return TOOLS
        return [{k: v for k, v in t.items() if k not in ("outputSchema", "title")} for t in TOOLS]

    def call(self, mid, params: dict) -> dict:
        name, args = params.get("name"), params.get("arguments") or {}
        if name not in {t["name"] for t in TOOLS}:
            return _error(mid, -32602, f"unknown tool: {name}")
        problem = _check_args(name, args)
        if problem:
            return _ok(mid, {"content": [{"type": "text", "text": problem}], "isError": True})
        try:
            if name == "tld_info":
                info = self.checker.tld_info(args["tld"])
                return _ok(mid, {"content": [{"type": "text", "text": json.dumps(info, ensure_ascii=False, indent=1)}],
                                 **({"structuredContent": info} if self._structured() else {})})
            results = self.checker.check(args["domains"]) if name == "check_domains" else self.checker.check_name(args["name"], args.get("tlds"))
        except LookupError as e:  # reference data could not be downloaded
            return _ok(mid, {"content": [{"type": "text", "text": f"namecheck could not load registry data: {e}"}], "isError": True})
        payload = {"results": [r.as_dict() for r in results]}
        content = [{"type": "text", "text": summary(results)}]
        if self._structured():
            return _ok(mid, {"content": content, "structuredContent": payload})
        content.append({"type": "text", "text": json.dumps(payload, ensure_ascii=False)})
        return _ok(mid, {"content": content})


def _check_args(name: str, args) -> str:
    if not isinstance(args, dict):
        return "arguments must be an object"
    if name == "check_domains":
        d = args.get("domains")
        if isinstance(d, str):
            args["domains"] = d = [x for x in d.replace(",", " ").split() if x]
        if not isinstance(d, list) or not d or not all(isinstance(x, str) for x in d):
            return "domains must be a non-empty list of names, such as [\"example.com\"]"
        if len(d) > MAX_NAMES:
            return f"at most {MAX_NAMES} names per call; split the list"
    elif name == "check_name":
        if not isinstance(args.get("name"), str) or not args["name"].strip():
            return "name must be a non-empty string, such as \"acme\""
        t = args.get("tlds")
        if isinstance(t, str):
            args["tlds"] = t = [x for x in t.replace(",", " ").split() if x]
        if t is not None and (not isinstance(t, list) or not all(isinstance(x, str) for x in t) or len(t) > MAX_NAMES):
            return f"tlds must be a list of up to {MAX_NAMES} TLDs, such as [\"com\", \"io\"]"
    elif name == "tld_info":
        if not isinstance(args.get("tld"), str) or not args["tld"].strip():
            return "tld must be a string, such as \"io\""
    return ""


def _ok(mid, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _error(mid, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def main() -> None:
    # Windows consoles default to a legacy code page; the protocol is UTF-8.
    for stream in (sys.stdin, sys.stdout):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    Server().serve()
