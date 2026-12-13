"""A made-up internet for the tests: registries, WHOIS servers and DNS that answer from tables.

Formats follow what the real services send (checked live in December 2026);
the records themselves are invented.
"""
from __future__ import annotations

import json
import os
import re
from urllib.parse import parse_qs, urlsplit

from namecheck.net import BOOTSTRAP_URL, DOH_URL, IANA_WHOIS, SUFFIX_LIST_URL, TLD_LIST_URL, Response

HERE = os.path.dirname(__file__)


def fixture(name: str) -> str:
    with open(os.path.join(HERE, "fixtures", name), encoding="utf-8") as f:
        return f.read()


def rdap_domain(name: str, registrar: str = "Example Registrar, Inc.") -> bytes:
    return json.dumps({
        "objectClassName": "domain",
        "ldhName": name.upper(),
        "status": ["client transfer prohibited"],
        "events": [{"eventAction": "registration", "eventDate": "2001-02-03T04:05:06Z"},
                   {"eventAction": "expiration", "eventDate": "2031-02-03T04:05:06Z"}],
        "entities": [{"objectClassName": "entity", "roles": ["registrar"], "handle": "9999",
                      "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", registrar]]]}],
    }).encode()


WHOIS_FOUND = {
    "icann": "Domain Name: {name}\nRegistry Domain ID: D1-EXAMPLE\nRegistrar: Example Registrar, Inc.\nCreation Date: 2001-02-03T04:05:06Z\n"
             "Registry Expiry Date: 2031-02-03T04:05:06Z\nDomain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited\n",
    "denic": "Domain: {name}\nStatus: connect\n",
    "eurid": "Domain: {name}\nScript: LATIN\n\nRegistrant:\n        NOT DISCLOSED!\n\nRegistrar:\n        Name: Example Registrar\n",
    "dnsbe": "Domain:\t{name}\nStatus:\tNOT AVAILABLE\nRegistered:\tTue Dec 12 2000\n",
    "gg": "Domain:\n     {name}\n\nDomain Status:\n     Active\n\nRegistrar:\n     Example Registrar (https://registrar.example)\n",
    "cnnic": "Domain Name: {name}\nROID: 20030311s10001s00000000-cn\nDomain Status: ok\nRegistrant: Example Ltd\n",
    "nicat": "% Copyright (c)2026 by NIC.AT\n%\ndomain:            {name}\nregistrar:         Example ( https://nic.at/registrar/1 )\n",
}
WHOIS_MISSING = {
    "icann": "No Data Found\nURL of the ICANN Whois Inaccuracy Complaint Form: https://www.icann.org/wicf/\n>>> Last update of WHOIS database: 2026-12-13T00:00:00Z <<<\n",
    "identity": "Domain not found.\n>>> Last update of WHOIS database: 2026-12-13T00:00:00Z <<<\n\nTerms of Use: Access to WHOIS information is provided to assist persons.\n",
    "co": "The queried object does not exist: DOMAIN NOT FOUND\n",
    "denic": "Domain: {name}\nStatus: free\n",
    "eurid": "Domain: {name}\nScript: LATIN\n\nStatus: AVAILABLE\n",
    "dnsbe": "Domain:\t{name}\nStatus:\tAVAILABLE\n",
    "gg": "NOT FOUND\n",
    "cnnic": "No matching record.\n",
    "nicat": "% Copyright (c)2026 by NIC.AT\n%\n% nothing found\n",
}
REFUSED = "Requests of this client are not permitted. Please use https://www.nic.example/whois/ for queries.\n"


class FakeNet:
    """Answers like the real services, from the tables passed in.

    rdap:   {tld: {"server": url, "registered": {names}, "mode": "normal"|"404-all"|"down"}}
    whois:  {tld: {"server": host, "style": key of WHOIS_FOUND, "missing": key of WHOIS_MISSING,
                   "registered": {names}, "mode": "normal"|"refuse"|"down"}}
    dns:    {name: "delegated"}; plus {"*.tld": "delegated"} for wildcard TLDs
    """

    def __init__(self, rdap=None, whois=None, dns=None, down=()):
        self.rdap = rdap or {}
        self.whois_tlds = whois or {}
        self.dns = dns or {}
        self.down = set(down)  # URLs that fail
        self.calls: list[str] = []

    # -- http ------------------------------------------------------------------
    def get(self, url: str, accept: str = "*/*") -> Response:
        self.calls.append("GET " + url)
        if url in self.down:
            return Response(None, error="timed out")
        if url == BOOTSTRAP_URL:
            services = [[[t], [cfg["server"]]] for t, cfg in self.rdap.items()]
            return Response(200, json.dumps({"version": "1.0", "services": services}).encode())
        if url == TLD_LIST_URL:
            return Response(200, fixture("tlds.txt").encode())
        if url == SUFFIX_LIST_URL:
            return Response(200, fixture("public_suffix_list.dat").encode())
        if url.startswith(DOH_URL):
            name = parse_qs(urlsplit(url).query)["name"][0]
            tld = name.rsplit(".", 1)[-1]
            if self.dns.get(name) == "delegated" or self.dns.get("*." + tld) == "delegated":
                return Response(200, json.dumps({"Status": 0, "Answer": [{"name": name + ".", "type": 2, "data": "ns1.example.net."}]}).encode())
            return Response(200, json.dumps({"Status": 3}).encode())
        for tld, cfg in self.rdap.items():
            if url.startswith(cfg["server"]):
                name = url.split("/domain/", 1)[1].lower()
                mode = cfg.get("mode", "normal")
                if mode == "down":
                    return Response(None, error="timed out")
                if mode == "404-all":
                    return Response(404, b'{"errorCode":404}')
                if name in cfg.get("registered", set()):
                    return Response(200, rdap_domain(name))
                return Response(404, b'{"errorCode":404,"title":"Not Found"}')
        return Response(404)

    # -- whois -----------------------------------------------------------------
    def whois(self, server: str, query: str) -> Response:
        self.calls.append(f"WHOIS {server} {query}")
        if server == IANA_WHOIS:
            cfg = self.whois_tlds.get(query)
            text = f"domain:       {query.upper()}\n" + (f"whois:        {cfg['server']}\n" if cfg and cfg.get("server") else "")
            return Response(200, text.encode())
        for tld, cfg in self.whois_tlds.items():
            if cfg.get("server") == server:
                mode = cfg.get("mode", "normal")
                if mode == "down":
                    return Response(None, error="timed out")
                if mode == "refuse" or (mode == "flaky" and self.calls.count(f"WHOIS {server} {query}") == 1):
                    return Response(200, REFUSED.encode())
                if query.lower() in cfg.get("registered", set()):
                    return Response(200, WHOIS_FOUND[cfg["style"]].format(name=query).encode())
                return Response(200, WHOIS_MISSING[cfg["missing"]].format(name=query).encode())
        return Response(None, error="connection refused")

    def count(self, pattern: str) -> int:
        return sum(bool(re.search(pattern, c)) for c in self.calls)
