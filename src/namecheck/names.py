"""Turning what a person or a model typed into the one name a registry knows.

`https://www.Exämple.com/x` is a subdomain of `xn--exmple-cua.com`, and only that
name can be registered. Asking a registry about `www.example.com` gets a 404,
which a careless checker reads as "available". This module finds the
registrable name first, using the ICANN part of the Public Suffix List.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)\Z")


class InvalidName(ValueError):
    """The text can't be a domain name. The message says why, in plain words."""


@dataclass(frozen=True)
class Name:
    domain: str  # the registrable name, in ASCII (punycode)
    tld: str  # its top-level domain
    suffix: str  # its public suffix: "com", "co.uk"
    typed: str  # what was asked about, cleaned
    unicode: str  # the registrable name, readable

    @property
    def note(self) -> str:
        if self.typed != self.domain and self.typed != self.unicode:
            return f"{self.typed} is a subdomain; only {self.unicode} can be registered, so that is what was checked"
        return ""


class SuffixList:
    """The ICANN section of the Public Suffix List: the suffixes under which registries sell names."""

    def __init__(self, text: str):
        self.rules: set[str] = set()
        self.wild: set[str] = set()
        self.exceptions: set[str] = set()
        icann = False
        for raw in text.splitlines():
            line = raw.strip()
            if "===BEGIN ICANN DOMAINS===" in line:
                icann = True
                continue
            if "===END ICANN DOMAINS===" in line:
                break
            if not icann or not line or line.startswith("//"):
                continue
            rule = _ascii(line.split()[0])
            if rule.startswith("!"):
                self.exceptions.add(rule[1:])
            elif rule.startswith("*."):
                self.wild.add(rule[2:])
            else:
                self.rules.add(rule)
        if not self.rules:
            raise ValueError("the Public Suffix List has no ICANN section")

    def suffix(self, labels: list[str]) -> str:
        """The public suffix of a name given as labels: the longest matching rule, exceptions first."""
        for i in range(len(labels)):  # longest candidate first
            cand = ".".join(labels[i:])
            if cand in self.exceptions:
                return ".".join(labels[i + 1:])
            parent = ".".join(labels[i + 1:])
            if cand in self.rules or (parent and parent in self.wild):
                return cand
        return labels[-1]  # the implicit "*" rule: every TLD is a suffix


def _ascii(text: str) -> str:
    """A name or rule in ASCII: Unicode labels become punycode (`xn--...`)."""
    out = []
    for label in text.split("."):
        prefix = "!" if label.startswith("!") else ""
        body = label[len(prefix):]
        if body in ("", "*") or body.isascii():
            out.append(prefix + body.lower())
        else:
            out.append(prefix + body.encode("idna").decode("ascii"))
    return ".".join(out)


def clean(text: str) -> str:
    """Strip what people paste around a name: a scheme, a path, a port, a trailing dot, spaces."""
    t = text.strip().strip("<>\"'`")
    if "://" in t:
        t = urlsplit(t).hostname or ""
    else:
        t = re.split(r"[/?#]", t, maxsplit=1)[0]
        if t.count(":") == 1:
            t = t.split(":", 1)[0]
        if "@" in t:
            t = t.rsplit("@", 1)[1]
    return t.strip().rstrip(".").lower()


def parse(text: str, suffixes: SuffixList, tlds: set[str] | None = None) -> Name:
    """The registrable name behind `text`, or InvalidName explaining why there is none."""
    typed = clean(text)
    if not typed:
        raise InvalidName("empty name")
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", typed) or ":" in typed:
        raise InvalidName(f"{text.strip()} is an IP address, not a domain name")
    try:
        labels = _ascii(typed).split(".")
    except UnicodeError:
        raise InvalidName(f"{text.strip()} has characters a domain name can't hold") from None
    if len(labels) < 2:
        raise InvalidName(f"{typed} has no top-level domain; add one, such as {typed}.com")
    for label in labels:
        if not _LABEL.match(label):
            why = "is empty" if not label else "is longer than 63 characters" if len(label) > 63 else "has a character other than letters, digits and inner hyphens"
            raise InvalidName(f"the part '{label}' of {typed} {why}")
    ascii_name = ".".join(labels)
    if len(ascii_name) > 253:
        raise InvalidName(f"{typed} is longer than 253 characters")
    tld = labels[-1]
    if tlds is not None and tld not in tlds:
        raise InvalidName(f".{tld} is not a top-level domain in the root zone, so nothing under it can be registered")
    suffix = suffixes.suffix(labels)
    if suffix == ascii_name:
        raise InvalidName(f"{typed} is a public suffix: names are registered under it, it is not one itself")
    keep = suffix.count(".") + 2
    domain = ".".join(labels[-keep:])
    return Name(domain=domain, tld=tld, suffix=suffix, typed=typed, unicode=to_unicode(domain))


def to_unicode(domain: str) -> str:
    out = []
    for label in domain.split("."):
        if label.startswith("xn--"):
            try:
                out.append(label.encode("ascii").decode("idna"))
                continue
            except UnicodeError:
                pass
        out.append(label)
    return ".".join(out)
