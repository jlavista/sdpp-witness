"""Single-file SDPP key observations for approved issues and maintainer dispatches."""

import argparse
import base64
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sys
import time

import sdpp
from sdpp import core, doh, tsa

import witness


PROFILE = "sdpp-key-observation-v2"
FILENAME = "observation.json"


@dataclass(frozen=True)
class Subject:
    domain: str
    selector: str
    reference: str
    expected_ph: str = ""
    worker: bool = False

    def __post_init__(self):
        witness.check_subject(self.domain, self.selector)
        if not re.fullmatch(r"(?:issue|run)-[1-9][0-9]{0,19}", self.reference):
            raise ValueError("Invalid observation reference")
        if self.worker and self.reference.startswith("issue-"):
            raise ValueError("Only a direct run can be dispatched by the Worker")
        if not isinstance(self.expected_ph, str):
            raise ValueError("Expected a fingerprint string")
        if self.expected_ph:
            sdpp.key_file_stem(self.expected_ph)
        elif self.reference.startswith("issue-"):
            raise ValueError("An issue requires the approved fingerprint")

    @classmethod
    def from_issue(cls, issue):
        req = witness.Request.from_issue(issue)
        return cls(req.domain, req.selector, f"issue-{req.number}", req.ph)

    @property
    def path(self):
        return Path("records", self.domain, self.selector, self.reference + ".json")

    def check_unused(self, root):
        path = root / self.path
        if self.reference.startswith("issue-"):
            legacy = path.with_name(self.reference[6:] + ".json")
            if legacy.exists() or legacy.with_suffix(".json.sdpp").exists():
                raise FileExistsError("A historical receipt already exists for this issue")
        if path.exists():
            raise FileExistsError("This observation already exists")


def observation(subject, line, resolvers, txt, pub, observed_at):
    algorithm, ph, _ = witness.active_key([line])
    if subject.expected_ph and ph != subject.expected_ph:
        raise ValueError("DNS differs from the approved fingerprint")
    if (not isinstance(resolvers, list) or len(resolvers) != 3
            or not all(isinstance(name, str) and name in doh.RESOLVERS for name in resolvers)
            or len(set(resolvers)) != 3):
        raise ValueError("Expected three distinct resolvers")
    if type(observed_at) is not int or not 0 < observed_at <= time.time():
        raise ValueError("Invalid observation time")
    domain, selector = subject.domain, subject.selector
    stem = sdpp.key_file_stem(ph)
    sdpp.validate_key_file(txt, domain, selector, algorithm, ph, stem + ".txt", dns_txt=line)
    sdpp.validate_key_file(pub, domain, selector, algorithm, ph, stem + ".pub")
    return {
        "type": PROFILE, "request": subject.reference, "domain": domain, "selector": selector,
        "trigger": "worker" if subject.worker else "issue" if subject.reference.startswith("issue-") else "maintainer",
        "ph": ph, "ph_source": "operator" if subject.expected_ph else "dns",
        "record": line, "resolvers": resolvers, "observed_at": observed_at,
        "record_url": sdpp.https_key_url(domain, selector, ph),
        "public_key_url": sdpp.public_key_url(domain, selector, ph),
        "record_base64": core.b64(txt), "public_key_base64": core.b64(pub),
    }


def capture(subject):
    answer = witness.agreement(subject.domain, subject.selector)
    _, ph, line = witness.active_key(answer.txt)
    if subject.expected_ph and ph != subject.expected_ph:
        raise ValueError("DNS differs from the approved fingerprint")
    txt = doh.fetch_https_key(subject.domain, subject.selector, ph, exact_url=True)
    sdpp.validate_key_file(txt, subject.domain, subject.selector, None, ph,
                           sdpp.key_file_stem(ph) + ".txt", dns_txt=line)
    # The pinned SDK exposes only the .txt wrapper. Use its same pinned transport for .pub;
    # hosts often label this extension as Microsoft Publisher. Validate the bytes, not the MIME type.
    path = "/.well-known/sdpp/" + sdpp.key_file_stem(ph) + ".pub"
    pub = doh._fetch(subject.domain, path, core.MAX_PUBLIC_KEY, 8, "SDPP public key",
                     media_type=None, exact_url=True)
    return witness.encode(observation(subject, line, list(answer.resolvers), txt, pub, int(time.time())))


def check(subject, data):
    if len(data) > 16384:
        raise ValueError("Oversized observation")
    item = json.loads(data)
    if not isinstance(item, dict) or not isinstance(item.get("record"), str):
        raise ValueError("Expected a key observation")
    try:
        txt = base64.b64decode(item["record_base64"], validate=True)
        pub = base64.b64decode(item["public_key_base64"], validate=True)
        expected = observation(subject, item["record"], item["resolvers"], txt, pub, item["observed_at"])
    except (KeyError, TypeError, sdpp.DiscoveryError) as exc:
        raise ValueError("Malformed observation fields") from exc
    if witness.encode(expected) != data:
        raise ValueError("Observation differs from the requested subject or canonical public files")
    return expected


def sign(subject, data, pem, passphrase):
    item = check(subject, data)
    if time.time() - item["observed_at"] > 300:
        raise ValueError("Observation expired before signing")
    key = witness.witness_key(pem, passphrase)
    signed = sdpp.sign_embedded(data, *witness.WITNESS, key, filename=FILENAME)
    query = sdpp.timestamp_request(signed, filename=FILENAME)
    _, stamped = tsa.Client().fetch(query, lambda response: sdpp.timestamp_attach(
        signed, query, response, "public", filename=FILENAME))
    return stamped


def verify(subject, signed):
    data = sdpp.strip_embedded(signed, filename=FILENAME)
    item = check(subject, data)
    local = sdpp.verify_offline(signed, filename=FILENAME)
    if (len(local) != 1 or not local[0].valid
            or (local[0].domain, local[0].selector) != witness.WITNESS):
        raise ValueError("Expected one valid embedded sdpp.net witness signature")
    report = sdpp.verify(signed, filename=FILENAME, local_dnssec=True, witnesses=(), tsa_roots="public")
    return witness.check_proof(subject, item, report)


def publish(root, subject, signed):
    subject.check_unused(root)
    verify(subject, signed)
    path = root / subject.path
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as out:
        out.write(signed)


def event_subject(event):
    if os.environ["GITHUB_EVENT_NAME"] == "issues":
        return Subject.from_issue(event["issue"])
    if os.environ["GITHUB_EVENT_NAME"] != "workflow_dispatch":
        raise ValueError("Unknown witness trigger")
    inputs = event["inputs"]
    return Subject(inputs["domain"], inputs["selector"], "run-" + os.environ["GITHUB_RUN_ID"],
                   inputs.get("expected_ph", ""), event["sender"]["type"] == "Bot")


def main():
    command = sys.argv[1]
    if command == "verify":
        parser = argparse.ArgumentParser()
        for field in ("domain", "selector", "reference", "file"):
            parser.add_argument(field)
        parser.add_argument("--expected-ph", default="")
        parser.add_argument("--worker", action="store_true")
        args = parser.parse_args(sys.argv[2:])
        subject = Subject(args.domain, args.selector, args.reference, args.expected_ph, args.worker)
        print("Verified:", verify(subject, Path(args.file).read_bytes())["public_key_url"])
        return
    subject = event_subject(json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes()))
    root = Path("public")
    temp = Path(os.environ["RUNNER_TEMP"]) / FILENAME
    if command == "observe":
        path = root / subject.path
        if path.exists():
            verify(subject, path.read_bytes())
            with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="ascii") as out:
                out.write("existing=true\n")
        else:
            subject.check_unused(root)
            temp.write_bytes(capture(subject))
    elif command == "sign":
        signed = sign(subject, temp.read_bytes(), os.environ.pop("SDPP_WITNESS_PEM"),
                      os.environ.pop("SDPP_WITNESS_PASSPHRASE"))
        temp.write_bytes(signed)
    elif command == "publish":
        publish(root, subject, temp.read_bytes())
    else:
        raise SystemExit("Expected observe, sign, publish or verify")


if __name__ == "__main__":
    main()
