"""The three places an answer can come from, and how each one's reply is read.

- RDAP: the registry's own JSON service. 200 means a registration exists; 404
  means it doesn't, but only from the registry's server (see check.py for how
  that server is tested before a 404 is believed).
- WHOIS: what registries without RDAP still run on port 43. Every registry
  words its reply differently, so replies are read with phrase lists and the
  phrase lists are tested per server against a known name before use.
- DNS: a registrable name that exists in DNS at all (any answer but NXDOMAIN)
  is listed in its TLD's zone, so it is registered. NXDOMAIN proves nothing:
  registered names are often never put in DNS.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import quote

from .net import DOH_URL, IANA_WHOIS, Net, Response

# --------------------------------------------------------------------------
# RDAP
# --------------------------------------------------------------------------


@dataclass
class Record:
    registrar: str | None = None
    created: str | None = None
    expires: str | None = None
    registry_status: list[str] = field(default_factory=list)


def rdap_url(server: str, domain: str) -> str:
    return server.rstrip("/") + "/domain/" + quote(domain)


def rdap_query(net: Net, server: str, domain: str) -> Response:
    r = net.get(rdap_url(server, domain), accept="application/rdap+json, application/json")
    if r.status == 200:
        data = r.json()
        if not isinstance(data, dict):
            return Response(None, r.body, r.headers, error="the RDAP server sent something that isn't JSON")
        code = data.get("errorCode")
        if isinstance(code, int) and code != 200:  # some servers send errors with HTTP 200
            return Response(code, r.body, r.headers)
        if data.get("objectClassName", "domain") != "domain":
            return Response(None, r.body, r.headers, error=f"the RDAP server answered with a {data.get('objectClassName')} object")
    return r


def rdap_record(r: Response) -> Record:
    data = r.json() or {}
    rec = Record(registry_status=[s for s in data.get("status", []) if isinstance(s, str)])
    for ev in data.get("events", []) or []:
        action, date = ev.get("eventAction"), ev.get("eventDate")
        if action == "registration":
            rec.created = date
        elif action == "expiration":
            rec.expires = date
    for ent in data.get("entities", []) or []:
        if "registrar" in (ent.get("roles") or []):
            rec.registrar = _vcard_name(ent) or ent.get("handle")
            break
    return rec


def _vcard_name(entity: dict) -> str | None:
    try:
        for prop in entity["vcardArray"][1]:
            if prop[0] == "fn" and isinstance(prop[3], str) and prop[3].strip():
                return prop[3].strip()
    except (KeyError, IndexError, TypeError):
        pass
    return None


# --------------------------------------------------------------------------
# WHOIS
# --------------------------------------------------------------------------

_NOT_FOUND = re.compile(
    r"^(?:no match\b|not found\b|no data found|domain not found|no entries found|nothing found|no matching record|"
    r"no object found|object does not exist|the queried object does not exist|domain (?:name )?(?:is )?(?:not registered|available)\b|"
    r"status:\s*(?:free|available)\b|domain status:\s*(?:free|available|no object found)\b|"
    r"(?:the )?domain(?: name)? \S+ (?:is|was) not found|\S+ is (?:free|available)\b)",
    re.I,
)
_FOUND = re.compile(
    r"^(?:registrar\s*:|registrant\b[^:]*:|creation date\s*:|created(?: on)?\s*:|registered(?: on)?\s*:|registry domain id\s*:|"
    r"domain name\s*:\s*\S|name servers?\s*:|nserver\s*:|status:\s*(?:connect|not available|active|ok|registered)\b|"
    r"registration date\s*:|expir\w* date\s*:)",
    re.I,
)
_REFUSED = re.compile(r"(limit (?:exceeded|reached)|exceeded|not permitted|too many|try again later|access denied|blacklist|rate limit|temporarily unavailable)", re.I)


_LABEL_LINE = re.compile(r"[A-Za-z][\w ./-]{0,40}:(?:\s|$)")


def whois_lines(text: str) -> list[str]:
    out = []
    for raw in text.splitlines():
        line = raw.strip().lstrip("%#>").strip()
        if line:
            out.append(line)
    return out


def whois_read(text: str) -> str:
    """'found', 'not_found', 'refused' or 'unclear' for one WHOIS reply."""
    lines = whois_lines(text)
    if not lines:
        return "unclear"
    found = any(_FOUND.match(l) for l in lines)
    missing = any(len(l) < 160 and _NOT_FOUND.match(l) for l in lines)
    if missing and not found:
        return "not_found"
    if found and not missing:
        return "found"
    if not found and not missing and len(lines) <= 4 and any(_REFUSED.search(l) for l in lines):
        return "refused"
    return "unclear"


def whois_fields(text: str) -> Record:
    rec = Record()
    lines = whois_lines(text)
    for i, l in enumerate(lines):
        key, _, val = l.partition(":")
        k, v = key.strip().lower(), val.strip()
        if not v and i + 1 < len(lines) and not _LABEL_LINE.match(lines[i + 1]):
            v = lines[i + 1].strip()  # "Registrar:" with the value on the next line
        if not v:
            continue
        if k in ("registrar", "sponsoring registrar", "registrar name") and not rec.registrar:
            rec.registrar = v
        elif k in ("creation date", "created", "created on", "registered", "registered on", "registration date") and not rec.created:
            rec.created = v
        elif k in ("registry expiry date", "expiration date", "expiry date", "expires", "expires on", "paid-till") and not rec.expires:
            rec.expires = v
        elif k in ("domain status", "status") and len(rec.registry_status) < 8:
            rec.registry_status.append(v.split()[0])
    return rec


def whois_server_for(net: Net, tld: str) -> tuple[str | None, str]:
    """(server, error) from IANA's own WHOIS, which names each TLD's registry server."""
    r = net.whois(IANA_WHOIS, tld)
    if r.status is None:
        return None, r.error or "no answer from whois.iana.org"
    m = re.search(r"^whois:\s*(\S+)", r.body.decode("utf-8", "replace"), re.M | re.I)
    return (m.group(1).lower() if m else None), ""


# --------------------------------------------------------------------------
# DNS over HTTPS
# --------------------------------------------------------------------------


def dns_delegated(net: Net, domain: str) -> str:
    """'delegated' (the name exists in DNS), 'absent' (NXDOMAIN) or 'error'.

    A NOERROR reply counts even with no NS records in it: names whose own zone
    is broken still answer NOERROR, because the TLD's zone lists them.
    """
    r = net.get(f"{DOH_URL}?name={quote(domain)}&type=NS", accept="application/dns-json")
    if r.status != 200:
        return "error"
    try:
        data = json.loads(r.body.decode("utf-8", "replace"))
    except ValueError:
        return "error"
    if data.get("Status") == 3:
        return "absent"
    if data.get("Status") != 0:
        return "error"
    return "delegated"
