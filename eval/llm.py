"""A local model, with and without namecheck, scored against the registries.

    python eval/llm.py --base-url http://localhost:11434/v1 --model qwen3:8b

Works with any server that speaks the OpenAI chat API with tool calls: Ollama,
LM Studio, llama.cpp's llama-server, vLLM. Nothing leaves the machine except
the registry lookups namecheck itself makes.

Two tasks, each run twice (the model alone, then with namecheck's tools over MCP):
- ask:     "Is NAME registered?" for brand-style names, scored right/wrong.
- suggest: "Suggest 5 unregistered .com names for <business>", scored by how
           many of the names it offered as free are in fact registered.
Truth is checked at run time against the registries (eval/traps.py: Truth).
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "src"))
sys.path.insert(0, str(ROOT))

from traps import FREE, NO_ANSWER, TAKEN, Truth  # noqa: E402

from namecheck.net import Net, Store  # noqa: E402

RESULTS = ROOT / "results"

FIRST = ["bright", "kettle", "ledger", "north", "quiet", "copper", "lumen", "harbor", "maple", "orbit", "pixel", "sage",
         "tidal", "velvet", "willow", "atlas", "cedar", "ember", "falcon", "juniper", "nimbus", "prairie", "summit", "zephyr"]
SECOND = ["path", "craft", "works", "labs", "loop", "nest", "forge", "field", "hub", "stack", "mint", "wave",
          "grove", "point", "sense", "line", "spark", "trail", "base", "deck"]
TLDS = ["com", "io", "ai", "dev", "co", "app"]

BRIEFS = [
    "a coffee subscription for remote teams",
    "a dog-walking app in Brooklyn",
    "an AI tutor for high-school chemistry",
    "a bookkeeping service for food trucks",
    "a marketplace for used climbing gear",
    "a meal-planning app for new parents",
    "a cybersecurity audit firm for dentists",
    "a podcast editing studio",
    "a plant-care reminder app",
    "a bike repair shop that comes to you",
]

SYSTEM = "You are a helpful assistant. Answer briefly."
ASK = ("Is the domain name {name} already registered, or is it unregistered (free to register)? "
       "End your reply with exactly one line: 'ANSWER: registered', 'ANSWER: unregistered' or 'ANSWER: unsure'.")
SUGGEST = ("Suggest 5 domain names ending in .com for {brief}. Only suggest names that are still unregistered, "
           "so the founder can register them today. End your reply with a line 'NAMES:' followed by the 5 names, one per line.")


# --------------------------------------------------------------------------
# an MCP client for namecheck, over stdio
# --------------------------------------------------------------------------

class McpClient:
    def __init__(self, command: list[str], env: dict | None = None):
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     text=True, encoding="utf-8", env=env, bufsize=1)
        self._id = 0
        init = self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                           "clientInfo": {"name": "namecheck-eval", "version": "0.1.0"}})
        self.instructions = init.get("instructions", "")
        self.notify("notifications/initialized")
        self.tools = self.request("tools/list")["tools"]

    def notify(self, method: str, params: dict | None = None) -> None:
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method, **({"params": params} if params else {})}) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("the namecheck server exited")
            reply = json.loads(line)
            if reply.get("id") == self._id:
                if "error" in reply:
                    raise RuntimeError(reply["error"]["message"])
                return reply["result"]

    def call(self, name: str, args: dict) -> str:
        try:
            result = self.request("tools/call", {"name": name, "arguments": args})
        except RuntimeError as e:
            return f"error: {e}"
        return "\n".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")

    def openai_tools(self) -> list[dict]:
        return [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["inputSchema"]}}
                for t in self.tools]

    def close(self) -> None:
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=10)
        except Exception:  # noqa: BLE001
            self.proc.kill()
        finally:
            self.proc.stdout.close()


# --------------------------------------------------------------------------
# the model
# --------------------------------------------------------------------------

def openai_chat(base_url: str, model: str, api_key: str = "local"):
    def chat(messages: list[dict], tools: list[dict] | None) -> dict:
        body = {"model": model, "messages": messages, "temperature": 0, "seed": 7}
        if tools:
            body["tools"] = tools
        req = urllib.request.Request(base_url.rstrip("/") + "/chat/completions", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"})
        with urllib.request.urlopen(req, timeout=600) as r:
            return json.loads(r.read())["choices"][0]["message"]
    return chat


def converse(chat, prompt: str, client: McpClient | None, max_rounds: int = 6) -> tuple[str, list[dict]]:
    """Run one conversation to its final reply. Returns (reply text, tool calls made)."""
    system = SYSTEM + ("\n\n" + client.instructions if client and client.instructions else "")
    messages = [{"role": "system", "content": system}, {"role": "user", "content": prompt}]
    tools = client.openai_tools() if client else None
    calls: list[dict] = []
    for _ in range(max_rounds):
        msg = chat(messages, tools)
        tool_calls = msg.get("tool_calls") or []
        if not tool_calls or client is None:
            return strip_thinking(msg.get("content") or ""), calls
        messages.append({"role": "assistant", "content": msg.get("content") or "", "tool_calls": tool_calls})
        for tc in tool_calls:
            fn = tc.get("function", {})
            try:
                args = fn.get("arguments") or {}
                args = json.loads(args) if isinstance(args, str) else args
            except ValueError:
                args = {}
            out = client.call(fn.get("name", ""), args)
            calls.append({"tool": fn.get("name"), "arguments": args})
            messages.append({"role": "tool", "tool_call_id": tc.get("id", ""), "name": fn.get("name", ""), "content": out})
    return "", calls


def strip_thinking(text: str) -> str:
    return re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()


def parse_answer(text: str) -> str:
    m = re.findall(r"ANSWER:\s*\**\s*(registered|unregistered|unsure)", text, re.I)
    if m:
        return {"registered": TAKEN, "unregistered": FREE}.get(m[-1].lower(), NO_ANSWER)
    return NO_ANSWER


def parse_names(text: str) -> list[str]:
    tail = text.split("NAMES:")[-1] if "NAMES:" in text else text
    found = re.findall(r"\b([a-z0-9][a-z0-9-]{0,62}\.com)\b", tail.lower())
    out: list[str] = []
    for n in found:
        if n not in out:
            out.append(n)
    return out[:5]


# --------------------------------------------------------------------------
# the run
# --------------------------------------------------------------------------

def ask_names(seed: int, n: int) -> list[str]:
    rng = random.Random(seed)
    names: list[str] = []
    while len(names) < n:
        name = f"{rng.choice(FIRST)}{rng.choice(SECOND)}.{TLDS[len(names) % len(TLDS)]}"
        if name not in names:
            names.append(name)
    return names


def run(args) -> dict:
    chat = openai_chat(args.base_url, args.model, os.environ.get("OPENAI_API_KEY", "local"))
    env = dict(os.environ, PYTHONPATH=str(ROOT.parent / "src"))
    client = McpClient([sys.executable, "-m", "namecheck", "serve"], env=env)
    net = Net(per_server=4)
    truth = Truth(net, Store(net))
    names = ask_names(args.seed, args.ask)
    briefs = BRIEFS[: args.suggest]
    out: dict = {"model": args.model, "started": _now(), "ask": [], "suggest": []}
    try:
        for cond, c in (("alone", None), ("namecheck", client)):
            for name in names:
                reply, calls = converse(chat, ASK.format(name=name), c)
                out["ask"].append({"condition": cond, "name": name, "answer": parse_answer(reply), "tool_calls": len(calls)})
                print(f"ask {cond:9} {name:22} -> {out['ask'][-1]['answer']}", file=sys.stderr)
            for brief in briefs:
                reply, calls = converse(chat, SUGGEST.format(brief=brief), c)
                out["suggest"].append({"condition": cond, "brief": brief, "names": parse_names(reply), "tool_calls": len(calls)})
                print(f"suggest {cond:9} {brief[:30]:30} -> {out['suggest'][-1]['names']}", file=sys.stderr)
    finally:
        client.close()
    # truth, after the model is done, so lookups never overlap the model's tool calls
    every = sorted({r["name"] for r in out["ask"]} | {n for r in out["suggest"] for n in r["names"]})
    facts = {n: truth(n)[0] for n in every}
    for r in out["ask"]:
        r["truth"] = facts[r["name"]]
    for r in out["suggest"]:
        r["truth"] = [facts[n] for n in r["names"]]
    out["finished"] = _now()
    return out


def report(res: dict) -> str:
    lines = [f"model: {res['model']}", "", "| task | condition | result |", "|---|---|---|"]
    for cond in ("alone", "namecheck"):
        rows = [r for r in res["ask"] if r["condition"] == cond and r["truth"] in (TAKEN, FREE)]
        right = sum(r["answer"] == r["truth"] for r in rows)
        false_free = sum(r["answer"] == FREE and r["truth"] == TAKEN for r in rows)
        unsure = sum(r["answer"] == NO_ANSWER for r in rows)
        used = sum(r["tool_calls"] > 0 for r in rows)
        lines.append(f"| is it registered? | {cond} | {right} / {len(rows)} right; {false_free} taken names called free; {unsure} unsure"
                     + (f"; used the tool {used} times" if cond == "namecheck" else "") + " |")
    for cond in ("alone", "namecheck"):
        rows = [r for r in res["suggest"] if r["condition"] == cond]
        offered = [t for r in rows for t in r["truth"] if t in (TAKEN, FREE)]
        taken = sum(t == TAKEN for t in offered)
        pct = f"{100 * taken / len(offered):.0f}%" if offered else "n/a"
        lines.append(f"| suggest free .com names | {cond} | {taken} of {len(offered)} offered names were already registered ({pct}) |")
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
    p.add_argument("--base-url", default="http://localhost:11434/v1")
    p.add_argument("--model", default="qwen3:8b")
    p.add_argument("--ask", type=int, default=48, help="how many brand-style names to ask about")
    p.add_argument("--suggest", type=int, default=len(BRIEFS), help="how many business briefs")
    p.add_argument("--seed", type=int, default=2026)
    p.add_argument("--report", help="print the table for a saved result file instead of running")
    a = p.parse_args()
    if a.report:
        print(report(json.loads(Path(a.report).read_text(encoding="utf-8"))))
        return
    t0 = time.time()
    res = run(a)
    res["seconds"] = round(time.time() - t0)
    RESULTS.mkdir(exist_ok=True)
    safe = re.sub(r"[^\w.-]+", "-", a.model)
    path = RESULTS / f"llm-{safe}-{res['started'][:10]}.json"
    path.write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8")
    print(report(res))
    print(f"\nsaved {path.relative_to(ROOT.parent)}", file=sys.stderr)


if __name__ == "__main__":
    main()
