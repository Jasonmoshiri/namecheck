# Results

## The trap set

[eval/traps.py](../eval/traps.py) scores three ways of answering "is this name free?" on 77 names. The names fall into seven groups, each chosen to catch the shortcuts out. The names are in [eval/data/traps.json](../eval/data/traps.json), and every answer from the run below is in [eval/results](../eval/results).

- **Truth** is the registry's own record. That is its RDAP server, as named in IANA's bootstrap file, or for TLDs without RDAP its WHOIS server, as named by IANA. A subdomain's truth is the record of the name it belongs to. A name under a TLD that isn't in the root zone is `invalid`.
- **dns:** "the name exists in DNS → taken; NXDOMAIN → free". This is what most quick checkers do, in its most generous form.
- **rdap.org:** "ask `https://rdap.org/domain/NAME`; 200 → taken, 404 → free". This is the common RDAP shortcut: it redirects to the registry when there is one.
- **namecheck:** this project.

namecheck reads the same records the truth comes from, so its row shows that it reads them correctly. The two shortcut rows are the point: they show how often the shortcuts disagree with the registry, and in which direction.

Run on 13 December 2026:

| method | right | says free, but it isn't | says taken, but it's free | no answer |
|---|---:|---:|---:|---:|
| dns | 58 / 77 | 18 | 0 | 1 |
| rdap.org | 48 / 77 ¹ | 22 | 0 | 7 |
| namecheck | 77 / 77 | 0 | 0 | 0 |

| group | names | dns | rdap.org | namecheck |
|---|---:|---:|---:|---:|
| registered and in use | 15 | 15 / 15 | 14 / 15 | 15 / 15 |
| registered, but not in DNS at all | 12 | 0 / 12 | 11 / 12 | 12 / 12 |
| registered, in a TLD with no RDAP server | 10 | 10 / 10 | 0 / 10 | 10 / 10 |
| a subdomain of a registered name | 10 | 9 / 10 | 0 / 10 | 10 / 10 |
| unregistered, in a TLD with RDAP | 14 | 14 / 14 | 14 / 14 | 14 / 14 |
| unregistered, in a TLD without RDAP | 10 | 10 / 10 | 9 / 10 | 10 / 10 |
| under a TLD that doesn't exist | 6 | 0 / 6 | 0 / 6 | 6 / 6 |

¹ Four of rdap.org's seven "no answer"s are registries rejecting a subdomain query with HTTP 400; that is how rdap.org behaves. The other three were timeouts from its rate limit: it allows about five requests and then answers 429 for ten seconds. Asked again slowly afterwards, rdap.org answered all three correctly, which would make its row 51 / 77. Its 22 wrong "free" answers stand either way.

What the shortcuts get wrong:

- **DNS can't see registrations that aren't in DNS.** All 12 names in the "not in DNS at all" group are registered at Verisign, and DNS called every one of them free. They were found by trying random four-letter .com names: 12 of 3,136 tries were registered but had no DNS. DNS also calls every name under a made-up TLD (`acme.crypto`, `shop.internal`) free, because those names don't exist anywhere.
- **rdap.org gives a false 404 where a TLD has no RDAP.** It said `google.io`, `github.io`, `google.de` and the rest of that group were all free. It also sends subdomains to the registry as they are, and the registry answers 404 or 400 for a name it doesn't hold.

### A mistake in the first version of this set

The first build picked the "not in DNS" names with an NS query that came back with no NS records. Ten of those twelve names turned out to be in DNS after all. Their parent zone lists them, but their own zone is broken, so an NS query comes back empty instead of NXDOMAIN. The set was rebuilt to require NXDOMAIN. namecheck's DNS rule changed to match: any answer other than NXDOMAIN shows the name exists, so the name is taken.

## A local model, with and without namecheck

[eval/llm.py](../eval/llm.py) asks a model running on the same machine two things. Each is asked twice: once with the model alone, and once with namecheck's tools over MCP.

- "Is NAME registered?", for 48 brand-style names (`northmint.com`, `cedarspark.io`, `nimbuslabs.ai`...).
- "Suggest 5 unregistered .com names for {a business}", for 10 business ideas. This is scored by how many of the offered names are already registered.

No results yet. This test needs a model server running on the same machine, and its numbers go here after the first full run. To run it yourself, use the command under [Development](../README.md#development).
