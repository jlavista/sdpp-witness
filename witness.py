"""Approved request identities and independently resolved DNS checks for the witness pilot."""

from dataclasses import dataclass
from pathlib import Path
import re

import sdpp
from sdpp import core, doh


WITNESS = ("sdpp.net", "witness1")


def check_subject(domain, selector):
    sdpp.dns_name(domain, selector)
    if (domain.endswith(doh.LOCAL_SUFFIXES) or domain == "home.arpa"
            or domain == WITNESS[0] or domain.endswith("." + WITNESS[0])):
        raise ValueError("Expected an independent public publisher domain")


@dataclass(frozen=True)
class Request:
    domain: str
    selector: str
    ph: str
    number: int

    def __post_init__(self):
        check_subject(self.domain, self.selector)
        sdpp.key_file_stem(self.ph)
        if type(self.number) is not int or self.number < 1:
            raise ValueError("Expected a public publisher domain and issue number")

    @classmethod
    def from_issue(cls, issue):
        body = (issue.get("body") or "").replace("\r\n", "\n").strip("\n")
        match = re.fullmatch(r"### Domain\n\n([a-z0-9.-]+)\n\n### Selector\n\n([a-z0-9-]+)"
                             r"\n\n### Expected ph\n\n([A-Za-z0-9+/]{86}==)", body)
        if not match:
            raise ValueError("Use the domain, selector and full expected ph fields in the request form")
        return cls(*match.groups(), issue["number"])

    @property
    def url(self):
        return sdpp.https_key_url(self.domain, self.selector, self.ph)

    @property
    def path(self):
        return Path("records", self.domain, self.selector, f"{self.number}.json")


def agreement(domain, selector):
    answer = doh.agreement(sdpp.dns_name(domain, selector), unanimous_revocation=True)
    if (answer.problem or answer.state != "insecure" or len(answer.resolvers) != 3
            or len(set(answer.resolvers)) != 3 or not set(answer.resolvers) <= set(doh.RESOLVERS)):
        raise ValueError("Expected three agreeing resolvers and a proven unsigned delegation")
    return answer


def witness_key(pem, passphrase):
    if not pem or not passphrase:
        raise ValueError("The protected witness signing environment is not configured")
    label = sdpp.key_file_label(pem)
    if (label.domain, label.selector) != WITNESS or not label.encrypted:
        raise ValueError("Expected the dedicated encrypted SDPP witness key")
    key = sdpp.load_key_file(pem, passphrase).key
    answer = doh.lookup(sdpp.dns_name(*WITNESS), local_dnssec=True)
    if (answer.problem or answer.state != "secure"
            or core.key_record(answer.txt)[2] != sdpp.dns_txt_record(sdpp.public_key(key))):
        raise ValueError("Witness key not confirmed by DNSSEC")
    return key
