# namecheck

[![tests](https://github.com/Jasonmoshiri/namecheck/actions/workflows/ci.yml/badge.svg)](https://github.com/Jasonmoshiri/namecheck/actions/workflows/ci.yml)

**Ask the registry, not the model.** namecheck is an MCP server and command line tool. It answers "is this domain registered?" from the registries' own records. When it can't confirm an answer, it says `unknown` instead of guessing.

Language models guess about domain names, and they guess with confidence. Many tools that check names have a quieter version of the same flaw: they treat "no DNS" or "RDAP 404" as "free". Those shortcuts are wrong in ways that are easy to measure, and this repository measures them.

```console
$ namecheck example.com www.github.com google.io zq7xk2probe.dev shop.crypto
NAME             STATUS        FROM  DETAIL
example.com      registered    rdap  RESERVED-Internet Assigned Numbers Authority; expires 2027-08-13
github.com       registered    rdap  MarkMonitor Inc.; expires 2028-10-09; www.github.com is a subdomain; only github.com can be registered, so that is what was checked
google.io        registered    dns
zq7xk2probe.dev  unregistered  rdap
shop.crypto      invalid       -     .crypto is not a top-level domain in the root zone, so nothing under it can be registered
```

## What the answers mean

| status | meaning |
|---|---|
| `registered` | The registry holds a record for the name, or the name is in DNS, which only a registered name can be. |
| `unregistered` | The registry's own service says it has no record, and that service has just passed a test (below). |
| `unknown` | It couldn't be confirmed either way, and `note` says why: the registry refused, timed out, or has no service namecheck can trust. |
| `invalid` | The name can't exist: there's no such top-level domain, it's a public suffix like `co.uk`, or a label is malformed. |

`unregistered` is not the same as "yours at the normal price". A registry can still reserve a name, block it or price it as premium. namecheck reports what the registry's records say and nothing more.

## How it decides

1. **It finds the name a registry actually holds.** `https://www.example.co.uk/x` is checked as `example.co.uk`, using the ICANN section of the [Public Suffix List](https://publicsuffix.org). Asking a registry about `www.example.com` gets a 404, and a careless checker reads that as "available".
2. **It asks the registry itself.** It uses the RDAP server named for that TLD in IANA's [bootstrap file](https://data.iana.org/rdap/dns.json). 230 of the 1,435 TLDs have no RDAP server, among them `.io`, `.co`, `.me`, `.us`, `.de` and `.eu`. For those it uses the registry's WHOIS server, as named by IANA.
3. **It tests a source before it believes a "not found".** A registry's service must say "no record" for a made-up name *and* "registered" for a name known to exist (the registry's own `nic.` name, or Google's). Only then does namecheck trust its "no record" answers. This catches the failure that breaks the common RDAP shortcut: a service that says 404 to everything. Each test runs once and is kept for a day, or an hour if it failed.
4. **DNS only ever proves a name is taken.** A name in DNS is registered. A name not in DNS proves nothing: registered names are often never put in DNS.
5. **Anything less is `unknown`, with the reason.** A wrong "it's free" is the expensive mistake.

It needs no API keys and has no dependencies beyond Python's standard library.

## Install

```console
pipx install git+https://github.com/Jasonmoshiri/namecheck
```

Then add it to your agent. `namecheck config <client>` prints the same snippets:

| client | setup |
|---|---|
| Claude Code | `claude mcp add namecheck -- namecheck serve` |
| Codex CLI | `~/.codex/config.toml`: `[mcp_servers.namecheck]`, `command = "namecheck"`, `args = ["serve"]` |
| Gemini CLI, Cursor, Claude Desktop | `"mcpServers": { "namecheck": { "command": "namecheck", "args": ["serve"] } }` |

## Tools

| tool | input | what it does |
|---|---|---|
| `check_domains` | `domains`: up to 50 names | the status of each, with registrar, dates and a plain-words note |
| `check_name` | `name`, optional `tlds` | one name under several TLDs (default `.com .net .org .io .ai .dev .app .co`) |
| `tld_info` | `tld` | which registry service answers for a TLD, and whether it passed its test |

Every tool is read-only. Results come both as text and as structured content, with an output schema. The server's instructions tell the model to report `unknown` as unknown.

## The score

[eval/traps.py](eval/traps.py) scores 77 names, chosen so that the usual shortcuts get them wrong. Each answer is compared with the registry's own record ([full results and method](docs/results.md)):

| method | right | says free, but it isn't |
|---|---:|---:|
| DNS: "not in DNS → free" | 58 / 77 | 18 |
| [rdap.org](https://rdap.org): "404 → free" | 48 / 77 | 22 |
| **namecheck** | **77 / 77** | **0** |

- **DNS called free** every registered name that isn't in DNS (12 of 12) and every name under a TLD that doesn't exist (6 of 6).
- **rdap.org called free** every registered name in a TLD with no RDAP server (10 of 10), such as `google.io` and `google.de`, and it got none of the subdomains right.
- **namecheck reads the same records the truth comes from**, so its row shows it reads them correctly. The table's point is the other two rows.

A second test, [eval/llm.py](eval/llm.py), asks a local model the same questions alone and with namecheck, and scores both against the registries.

## What it does not do

- **Price and premium names.** Registries don't publish prices over RDAP or WHOIS. Ask a registrar before you promise anyone a name.
- **Trademarks.** An unregistered domain can still infringe a trademark.
- **Every TLD.** Some registries block or rate-limit automated WHOIS (`.ch`, `.es` and others). For those, namecheck can show a name is taken when it's in DNS, and otherwise says `unknown`.
- **Your privacy, entirely.** Checking a name sends it to the registry, to IANA and to a DNS resolver (Cloudflare's, unless you set `NAMECHECK_DOH`). Don't check names you need to keep secret.

## Development

```console
PYTHONPATH=src python -m unittest discover -s tests     # offline: a made-up internet stands in
python eval/traps.py run                                # live: the trap set
python eval/llm.py --base-url http://localhost:8080/v1 --model qwen3-8b
```

CI runs the tests on Linux (Python 3.11 to 3.14), macOS and Windows.

## How it's built

I ship software by directing AI coding agents and owning its correctness. namecheck was built with Claude Code. Its rules come from mistakes measured on live registries, and every score here comes from a run you can repeat.

## License

MIT
