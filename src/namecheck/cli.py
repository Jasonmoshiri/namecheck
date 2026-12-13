"""Command line: check names, look at a TLD, run the MCP server, print client config."""
from __future__ import annotations

import argparse
import json
import shutil
import sys

from . import __version__
from .check import DEFAULT_TLDS, Checker, Result

SNIPPETS = {
    "claude": "claude mcp add namecheck -- namecheck serve",
    "codex": '[mcp_servers.namecheck]\ncommand = "namecheck"\nargs = ["serve"]\n\n# in ~/.codex/config.toml',
    "gemini": '{\n  "mcpServers": {\n    "namecheck": { "command": "namecheck", "args": ["serve"] }\n  }\n}\n\n// in ~/.gemini/settings.json',
    "cursor": '{\n  "mcpServers": {\n    "namecheck": { "command": "namecheck", "args": ["serve"] }\n  }\n}\n\n// in ~/.cursor/mcp.json',
    "desktop": '{\n  "mcpServers": {\n    "namecheck": { "command": "namecheck", "args": ["serve"] }\n  }\n}\n\n// in claude_desktop_config.json (Settings > Developer > Edit Config)',
}


def table(results: list[Result]) -> str:
    rows = [("NAME", "STATUS", "FROM", "DETAIL")]
    for r in results:
        detail = []
        if r.registrar:
            detail.append(r.registrar)
        if r.expires:
            detail.append("expires " + r.expires[:10])
        if r.note and (r.status in ("unknown", "invalid") or r.domain != r.input.lower().strip()):
            detail.append(r.note)
        rows.append((r.domain or r.input, r.status, r.source or "-", "; ".join(detail)))
    w0 = max(len(r[0]) for r in rows)
    w1 = max(len(r[1]) for r in rows)
    w2 = max(len(r[2]) for r in rows)
    width = shutil.get_terminal_size((120, 20)).columns
    out = []
    for name, status, src, detail in rows:
        line = f"{name:<{w0}}  {status:<{w1}}  {src:<{w2}}  {detail}"
        out.append(line if len(line) <= width else line[: width - 1] + "…")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    commands = {"check", "name", "tld", "serve", "config"}
    if argv and argv[0] not in commands and not argv[0].startswith("-"):
        argv.insert(0, "check")  # `namecheck example.com` means `namecheck check example.com`

    p = argparse.ArgumentParser(prog="namecheck", description="Domain registration status from the registries themselves.")
    p.add_argument("--version", action="version", version=f"namecheck {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check domain names")
    c.add_argument("domains", nargs="+")
    c.add_argument("--json", action="store_true", help="print JSON")
    n = sub.add_parser("name", help="check one name under several TLDs")
    n.add_argument("name")
    n.add_argument("--tlds", default=",".join(DEFAULT_TLDS), help=f"comma-separated (default: {','.join(DEFAULT_TLDS)})")
    n.add_argument("--json", action="store_true")
    t = sub.add_parser("tld", help="show how a TLD is checked")
    t.add_argument("tld")
    sub.add_parser("serve", help="run the MCP server on stdio")
    cf = sub.add_parser("config", help="print the MCP config for a client")
    cf.add_argument("client", choices=sorted(SNIPPETS))
    a = p.parse_args(argv)

    if a.cmd == "serve":
        from .mcp import main as serve

        serve()
        return 0
    if a.cmd == "config":
        print(SNIPPETS[a.client])
        return 0
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    checker = Checker()
    try:
        if a.cmd == "tld":
            print(json.dumps(checker.tld_info(a.tld), indent=2, ensure_ascii=False))
            return 0
        results = checker.check(a.domains) if a.cmd == "check" else checker.check_name(a.name, a.tlds.split(","))
    except LookupError as e:
        print(f"namecheck: {e}", file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps([r.as_dict() for r in results], indent=2, ensure_ascii=False))
    else:
        print(table(results))
    return 0
