"""Sign the exact publisher JSON for approved issues and maintainer dispatches."""

import argparse
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import sys
import time

import sdpp
from sdpp import core, doh, tsa

import witness


FILENAME = "publisher.json"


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


class Conflict(ValueError):
    """A well-formed but different record at the approved URL. Never sign it."""


@dataclass(frozen=True)
class Capture:
    body: bytes
    diagnostics: bytes


@dataclass(frozen=True)
class Verified:
    key: sdpp.PublishedKey
    source: str
    signed_at: int
    trusted_at: int


def approved_dns(subject, txt):
    try:
        algorithm, _, line, cutoff = core.key_record(txt)
    except sdpp.DiscoveryError as exc:
        raise ValueError("Expected a single valid DNS record") from exc
    if algorithm not in sdpp.ALGORITHMS or (cutoff is not None and cutoff <= time.time()):
        raise ValueError("Unsupported algorithm or expired key")
    return line, core.publication_ph(line, subject.expected_ph or None)


def diagnostics(subject, line, resolvers, observed_at):
    return json.dumps({"request": asdict(subject), "dns": line, "resolvers": resolvers,
                       "observed_at": observed_at}, sort_keys=True).encode("ascii")


def capture(subject):
    answer = witness.agreement(subject.domain, subject.selector)
    line, ph = approved_dns(subject, answer.txt)
    body = doh.fetch_https_key(subject.domain, subject.selector, ph, exact_url=True)
    captured = Capture(body, diagnostics(subject, line, answer.resolvers, int(time.time())))
    check(subject, captured)
    return captured


def check(subject, captured):
    if len(captured.diagnostics) > 2048:
        raise ValueError("Oversized diagnostics")
    info = json.loads(captured.diagnostics)
    if not isinstance(info, dict) or not isinstance(info.get("dns"), str):
        raise ValueError("Invalid diagnostics")
    when, resolvers = info.get("observed_at"), info.get("resolvers")
    if (type(when) is not int or not 0 < when <= time.time()
            or not isinstance(resolvers, list) or len(resolvers) != 3
            or not all(isinstance(name, str) and name in doh.RESOLVERS for name in resolvers)
            or len(set(resolvers)) != 3
            or captured.diagnostics != diagnostics(subject, info["dns"], resolvers, when)):
        raise ValueError("Invalid request, observation time or resolver diagnostics")
    line, ph = approved_dns(subject, [info["dns"]])
    item = sdpp.inspect_key_file(captured.body)
    try:
        item.check(subject.domain, subject.selector, ph, filename=sdpp.key_file_stem(ph) + ".json", dns_txt=line)
    except sdpp.FormatError as exc:
        raise Conflict(f"Conflicting publisher JSON; not signing: {exc}") from exc
    return sdpp.https_key_url(subject.domain, subject.selector, ph), when, line


def sign(subject, captured, pem, passphrase):
    url, observed_at, line = check(subject, captured)
    if int(time.time()) - observed_at > 300:
        raise ValueError("Observation expired before signing")
    fresh = witness.agreement(subject.domain, subject.selector)
    if approved_dns(subject, fresh.txt)[0] != line:
        raise Conflict("Publisher DNS changed after capture; not signing")
    key = witness.witness_key(pem, passphrase)
    # Resolving the witness key can take time. Recheck retirement and age at signing.
    check(subject, captured)
    signed_at = int(time.time())
    if not 0 <= signed_at - observed_at <= 300:
        raise ValueError("Observation expired before signing")
    signed = sdpp.sign_embedded(captured.body, *witness.WITNESS, key, filename=FILENAME,
                                source=url, time=signed_at)
    query = sdpp.timestamp_request(signed, filename=FILENAME)
    _, stamped = tsa.Client().fetch(query, lambda response: sdpp.timestamp_attach(
        signed, query, response, "public", filename=FILENAME))
    if sdpp.strip_embedded(stamped, filename=FILENAME) != captured.body:
        raise ValueError("Signed JSON did not restore the captured bytes")
    return stamped


def verify(subject, signed):
    """Check the signed copy, independently of the publisher's current DNS or website."""
    found = sdpp.extract_embedded(signed, filename=FILENAME)
    if not found or found.format != "json" or not found.payload:
        raise ValueError("Expected a signed JSON file")
    lines = sdpp.parse_sidecar(found.payload)
    if len(lines) != 1:
        raise ValueError("Expected exactly one witness signature")
    record = sdpp.parse_record(lines[0])
    item = sdpp.inspect_key_file(found.content)
    ph = subject.expected_ph or item.ph
    if not ph:
        raise ValueError("Revocation requires the approved original full ph")
    item.check_identity(subject.domain, subject.selector, None)
    if item.ph is not None and item.ph != ph:
        raise ValueError("Signed key differs from the approved fingerprint")
    url = sdpp.https_key_url(subject.domain, subject.selector, ph)
    if record.source != url:
        raise ValueError("Missing or incorrect signed source URL")
    if item.not_after is not None and item.not_after <= record.time:
        raise ValueError("Key already expired at signing")
    local = sdpp.verify_offline(signed, filename=FILENAME)
    if (len(local) != 1 or not local[0].valid
            or (local[0].domain, local[0].selector) != witness.WITNESS):
        raise ValueError("Expected one valid embedded sdpp.net witness signature")
    report = sdpp.verify(signed, filename=FILENAME, local_dnssec=True, witnesses=(), tsa_roots="public")
    if report.binding != "json" or len(report.records) != 1:
        raise ValueError("Expected one JSON witness signature")
    result = report.records[0]
    proof = result.time_evidence
    if (result.status != sdpp.VERIFIED_DNSSEC or (result.domain, result.selector) != witness.WITNESS
            or not proof or proof.status != "trusted" or proof.trusted_time is None
            or abs(proof.trusted_time - record.time) > 600):
        raise ValueError("Expected the designated DNSSEC witness and a trusted timestamp within 600s of signing")
    return Verified(item, url, record.time, proof.trusted_time)


def check_current(subject, verified):
    """A matching tombstone confirms a revocation, never authorization."""
    answer = witness.agreement(subject.domain, subject.selector)
    if core.key_record(answer.txt)[1] is None and verified.key.ph is not None:
        raise ValueError("Publisher DNS now revokes the witnessed key")
    line, ph = approved_dns(subject, answer.txt)
    try:
        verified.key.check(subject.domain, subject.selector, ph, filename=sdpp.key_file_stem(ph) + ".json",
                           dns_txt=line)
    except sdpp.FormatError as exc:
        raise ValueError("The publisher's current DNS differs from the signed JSON") from exc
    return "revoked" if verified.key.ph is None else "active"


def publish(root, subject, signed, captured):
    subject.check_unused(root)
    url, observed_at, _ = check(subject, captured)
    verified = verify(subject, signed)
    if (verified.source != url or not 0 <= verified.signed_at - observed_at <= 300
            or sdpp.strip_embedded(signed, filename=FILENAME) != captured.body):
        raise ValueError("Signed copy did not match this capture")
    check_current(subject, verified)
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
    if set(inputs) - {"domain", "selector", "expected_ph"}:
        raise ValueError("Unexpected dispatch inputs")
    if event["sender"]["type"] == "Bot" and inputs.get("expected_ph"):
        raise ValueError("Only a maintainer can approve an original fingerprint")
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
        parser.add_argument("--witness-only", action="store_true")
        args = parser.parse_args(sys.argv[2:])
        subject = Subject(args.domain, args.selector, args.reference, args.expected_ph, args.worker)
        verified = verify(subject, Path(args.file).read_bytes())
        print(f"Verified witness signature: {verified.source}; t={verified.signed_at}; "
              f"trusted timestamp={verified.trusted_at}")
        if not args.witness_only:
            try:
                print("Current publisher DNS:", check_current(subject, verified))
            except (ValueError, sdpp.DiscoveryError) as exc:
                raise SystemExit(f"Current publisher DNS not confirmed: {exc}") from exc
        return
    subject = event_subject(json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes()))
    root = Path("public")
    work = Path(os.environ["RUNNER_TEMP"])
    body, metadata, copy = work / FILENAME, work / "diagnostics.json", work / "signed.json"
    if command == "observe":
        path = root / subject.path
        if path.exists():
            check_current(subject, verify(subject, path.read_bytes()))
            with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="ascii") as out:
                out.write("existing=true\n")
        else:
            subject.check_unused(root)
            captured = capture(subject)
            body.write_bytes(captured.body)
            metadata.write_bytes(captured.diagnostics)
    elif command == "sign":
        signed = sign(subject, Capture(body.read_bytes(), metadata.read_bytes()), os.environ.pop("SDPP_WITNESS_PEM"),
                      os.environ.pop("SDPP_WITNESS_PASSPHRASE"))
        copy.write_bytes(signed)
    elif command == "publish":
        publish(root, subject, copy.read_bytes(), Capture(body.read_bytes(), metadata.read_bytes()))
    else:
        raise SystemExit("Expected observe, sign, publish or verify")


if __name__ == "__main__":
    try:
        main()
    except Conflict as exc:
        raise SystemExit(f"Unsigned conflict: {exc}") from exc
