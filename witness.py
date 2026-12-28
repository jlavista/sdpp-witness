"""Observe a public SDPP record and issue a detached, timestamped witness receipt."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sys
import time

import sdpp
from sdpp import core, doh, tsa


WITNESS = ("sdpp.net", "witness1")
PROFILE = "sdpp-key-observation-v1"


@dataclass(frozen=True)
class Request:
    domain: str
    selector: str
    ph: str
    number: int

    def __post_init__(self):
        sdpp.dns_name(self.domain, self.selector)
        sdpp.key_file_stem(self.ph)
        if (type(self.number) is not int or self.number < 1 or self.domain.endswith(doh.LOCAL_SUFFIXES)
                or self.domain == "home.arpa" or self.domain == WITNESS[0]):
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


def active_record(request, txt):
    try:
        algorithm, fingerprint, line, cutoff = core.key_record(txt)
    except sdpp.DiscoveryError as exc:
        raise ValueError("Expected a single valid DNS record") from exc
    if algorithm not in sdpp.ALGORITHMS or fingerprint is None or (cutoff is not None and cutoff <= time.time()):
        raise ValueError("The selector must have a supported, active key")
    if core.b64(fingerprint) != request.ph:
        raise ValueError("DNS key hash mismatch with approved ph")
    return line


def current_record(request):
    answer = doh.agreement(sdpp.dns_name(request.domain, request.selector))
    if answer.problem or answer.state != "insecure" or len(set(answer.resolvers)) != 3:
        raise ValueError("Expected three agreeing resolvers and a proven unsigned delegation")
    return active_record(request, answer.txt), answer.resolvers


def checked_file(request, line, body):
    sdpp.validate_key_file(body, request.domain, request.selector, None, request.ph,
                           sdpp.key_file_stem(request.ph) + ".txt", dns_txt=line)
    return body.removesuffix(b"\n").decode("ascii")


def observe(request):
    line, resolvers = current_record(request)
    body = doh.fetch_https_key(request.domain, request.selector, request.ph, exact_url=True)
    return {
        "type": PROFILE, "domain": request.domain, "selector": request.selector,
        "ph": request.ph, "url": request.url, "record": line, "https_record": checked_file(request, line, body),
        "resolvers": list(resolvers),
        "observed_at": int(time.time()), "issue": request.number,
    }


def encode(observation):
    return (json.dumps(observation, sort_keys=True, indent=2) + "\n").encode("ascii")


def check_observation(request, data):
    item = json.loads(data)
    if (not isinstance(item, dict) or encode(item) != data
            or set(item) != {"type", "domain", "selector", "ph", "url", "record", "https_record",
                             "resolvers", "observed_at", "issue"}
            or item["type"] != PROFILE or item["url"] != request.url
            or Request(item["domain"], item["selector"], item["ph"], item["issue"]) != request
            or type(item["observed_at"]) is not int or not 0 < item["observed_at"] <= time.time()
            or not isinstance(item["record"], str) or not isinstance(item["https_record"], str)
            or not isinstance(item["resolvers"], list) or len(item["resolvers"]) != 3
            or not all(isinstance(name, str) for name in item["resolvers"])
            or len(set(item["resolvers"])) != 3 or not set(item["resolvers"]) <= set(doh.RESOLVERS)):
        raise ValueError("Unexpected witness receipt or request identity")
    line = active_record(request, [item["record"]])
    if checked_file(request, line, item["https_record"].encode("ascii")) != item["https_record"]:
        raise ValueError("Expected an HTTPS receipt line without a line ending")
    return item


def sign(request, data, pem, passphrase):
    item = check_observation(request, data)
    if time.time() - item["observed_at"] > 300:
        raise ValueError("Observation expired before signing; repeat the checks")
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
    signature = sdpp.sign_detached(data, *WITNESS, key)
    query = sdpp.timestamp_request(signature)
    _, stamped = tsa.Client().fetch(query, lambda response: sdpp.timestamp_attach(signature, query, response, "public"))
    return stamped


def verify_receipt(request, data, signature):
    item = check_observation(request, data)
    report = sdpp.verify(data, sidecar=signature, local_dnssec=True, witnesses=(), tsa_roots="public")
    if len(report.records) != 1:
        raise ValueError("Expected one witness signature")
    result = report.records[0]
    proof = result.time_evidence
    if (result.status != sdpp.VERIFIED_DNSSEC or (result.domain, result.selector) != WITNESS
            or not proof or proof.status != "trusted" or proof.trusted_time is None
            or abs(proof.trusted_time - item["observed_at"]) > 600):
        raise ValueError("Expected the designated DNSSEC witness and a trusted timestamp near the observation")
    if current_record(request)[0] != item["record"]:
        raise ValueError("The publisher's current DNS record differs from the receipt")
    return item


def publish(root, request, data, signature):
    verify_receipt(request, data, signature)
    path = root / request.path
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.with_suffix(".json.sdpp").exists():
        raise FileExistsError("The numbered signature already exists")
    # The numbered pair is immutable. Only the convenience aliases move.
    for target in (path, path.with_name("latest.json")):
        mode = "xb" if target == path else "wb"
        with target.open(mode) as receipt:
            receipt.write(data)
        with target.with_suffix(".json.sdpp").open(mode) as sidecar:
            sidecar.write(signature)


def main():
    command, *args = sys.argv[1:]
    if command == "verify":
        domain, selector, ph, number, filename = args
        request = Request(domain, selector, ph, int(number))
        item = verify_receipt(request, Path(filename).read_bytes(), Path(filename + ".sdpp").read_bytes())
        print(f"Verified witness observation of {request.url} at {item['observed_at']}; live DNS agrees.")
        return

    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    request = Request.from_issue(event["issue"])
    data_file = Path(os.environ["RUNNER_TEMP"]) / "observation.json"
    if command == "observe":
        existing = Path("public") / request.path
        if existing.exists():
            verify_receipt(request, existing.read_bytes(), existing.with_suffix(".json.sdpp").read_bytes())
            with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
                output.write("existing=true\n")
            return
        data_file.write_bytes(encode(observe(request)))
    elif command == "sign":
        data = data_file.read_bytes()
        signature = sign(request, data, os.environ.pop("SDPP_WITNESS_PEM"), os.environ.pop("SDPP_WITNESS_PASSPHRASE"))
        data_file.with_suffix(".json.sdpp").write_bytes(signature)
    elif command == "publish":
        publish(Path("public"), request, data_file.read_bytes(), data_file.with_suffix(".json.sdpp").read_bytes())
    else:
        raise SystemExit("Expected observe, sign, publish or verify DOMAIN SELECTOR PH ISSUE FILE")


if __name__ == "__main__":
    main()
