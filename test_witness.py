import base64
import copy
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, patch

import sdpp

import requests_workflow as workflow
import witness


PUBLIC = sdpp.public_key(sdpp.generate_key())
PH = sdpp.key_fingerprint(PUBLIC)
digest = bytearray(base64.b64decode(PH))
digest[-1] ^= 1
OTHER_PH = base64.b64encode(digest).decode()


def event():
    return {
        "action": "labeled", "label": {"name": "witness-approved"}, "sender": {"login": "reviewer"},
        "issue": {
            "id": 51, "number": 9, "state": "open", "updated_at": "2026-12-25T00:00:00Z",
            "body": f"### Domain\r\n\r\nexample.org\r\n\r\n### Selector\r\n\r\nkey1\r\n\r\n### Expected ph\r\n\r\n{PH}",
            "labels": [{"name": "witness-request"}, {"name": "witness-approved"}],
        },
    }


class Requests(unittest.TestCase):
    def test_open_and_edit_never_approve(self):
        for action in ("opened", "edited"):
            data = event()
            data["action"] = action
            if action == "opened":
                data["issue"]["labels"].pop()
            with patch.object(workflow, "api") as api:
                self.assertFalse(workflow.review(data))
                if action == "edited":
                    self.assertEqual(api.call_args_list[0].args, ("DELETE", "issues/9/labels/witness-approved"))
                self.assertIn("key1._sdpp.example.org", api.call_args.args[2]["body"])
                self.assertIn(PH, api.call_args.args[2]["body"])

    def test_form_rejects_extra_fields_and_noncanonical_names(self):
        for value in ("https://example.org", "127.0.0.1", "test.local", "nested.internal", "example.org:444",
                      "foo@example.org", "Example.org", "example.org/extra", "example.org\n\n### Domain\n\nx.org"):
            issue = event()["issue"]
            issue["body"] = issue["body"].replace("example.org", value)
            with self.subTest(domain=value), self.assertRaises(ValueError):
                witness.Request.from_issue(issue)
        with self.assertRaises(ValueError):
            witness.Request("example.org", "../key1", PH, 9)

    def test_requires_one_canonical_full_hash(self):
        issue = event()["issue"]
        for value in ("", PH.rstrip("="), PH + "\n\n### Expected ph\n\n" + PH, "A" * 85 + "B==",
                      "ph=" + PH, sdpp.key_file_stem(PH)):
            with self.subTest(value=value), self.assertRaises(ValueError):
                witness.Request.from_issue(issue | {"body": issue["body"].replace(PH, value)})
        with self.assertRaises(ValueError):
            witness.Request.from_issue(issue | {"body": issue["body"].split("\r\n\r\n### Expected")[0]})

    def test_maintainer_and_unchanged_snapshot_required(self):
        data = event()
        for role, change in (("triage", {}), ("write", {}), ("maintain", {"state": "closed"}),
                             ("admin", {"body": data["issue"]["body"].replace("key1", "key2")}),
                             ("admin", {"body": data["issue"]["body"].replace(PH, OTHER_PH)}),
                             ("admin", {"updated_at": "2026-12-25T00:00:03Z"}), ("admin", {"labels": []})):
            with self.subTest(role=role, change=change), patch.object(workflow, "api", side_effect=[
                {"role_name": role}, data["issue"] | change,
            ]), self.assertRaises(ValueError):
                workflow.review(data)
        with patch.object(workflow, "api", side_effect=[{"role_name": "maintain"}, copy.deepcopy(data["issue"])]):
            self.assertTrue(workflow.review(data))


class Observation(unittest.TestCase):
    def test_current_example_is_canonical_and_old_receipts_are_historical(self):
        root = Path(__file__).parent / "public"
        ph = "Mf8FkaJmZy+cj88HurikN3SG5CWS+weI1tqjLmdlaKkX9DBgNSgatU/XGm84+iRe448ueEjdNVzLqMSix2Reyg=="
        sample = (root / "examples" / "observation.json").read_bytes()
        checked = witness.check_observation(witness.Request("example.org", "key1", ph, 9), sample)
        self.assertEqual(checked["ph"], ph)
        self.assertEqual(checked["https_record"], checked["record"].replace("SDPP1;", "SDPP1; d=example.org; s=key1;"))
        first = (root / "records" / "verysimpleprovenance.org" / "key1" / "1.json").read_bytes()
        prior = witness.Request("verysimpleprovenance.org", "key1",
                                "Y3ydMG+JSYJoIV/38NCccwUA0rgNX+YanTlXirwuyLLO4iECdGo23Q2JdrIgeziDIoe1S+6d6CbTBDG9fZ7okg==", 1)
        with self.assertRaisesRegex(ValueError, "Unexpected witness receipt"):
            witness.check_observation(prior, first)

    @classmethod
    def setUpClass(cls):
        cls.request = witness.Request.from_issue(event()["issue"])
        cls.line = sdpp.dns_txt_record(PUBLIC)
        cls.labeled = sdpp.https_key_file(PUBLIC, "example.org", "key1").rstrip("\n")
        cls.answer = sdpp.Answer((cls.line,), "insecure", ("google", "cloudflare", "quad9"))
        cls.key = sdpp.generate_key()
        cls.pem = sdpp.export_private_key(cls.key, *witness.WITNESS, "temporary")
        cls.dns = sdpp.Answer((sdpp.dns_txt_record(sdpp.public_key(cls.key)),), "secure")

    def setUp(self):
        self.dns_query = self.enterContext(patch.object(witness.doh, "agreement", return_value=self.answer))
        self.fetch = self.enterContext(patch.object(witness.doh, "fetch_https_key", return_value=self.labeled.encode() + b"\n"))

    def test_dns_must_qualify_before_contacting_the_publisher(self):
        for a in (sdpp.Answer((self.line,), "secure"), sdpp.Answer((), "indeterminate", problem="disagreement"),
                  sdpp.Answer((self.line,), "insecure", ("google", "google", "quad9")),
                  sdpp.Answer((self.line.replace(PH, OTHER_PH),), "insecure", self.answer.resolvers),
                  sdpp.Answer((self.labeled,), "insecure", self.answer.resolvers),
                  sdpp.Answer((sdpp.revocation_txt_record(),), "insecure", self.answer.resolvers),
                  sdpp.Answer((self.line + "; na=1",), "insecure", self.answer.resolvers)):
            self.dns_query.return_value = a
            with self.subTest(answer=a), self.assertRaises(ValueError):
                witness.observe(self.request)
        self.fetch.assert_not_called()

    def test_exact_https_including_retirement_cutoff(self):
        cutoff = f"; na={int(time.time()) + 86400}"
        line, labeled = self.line + cutoff, self.labeled + cutoff
        self.dns_query.return_value = sdpp.Answer((line,), "insecure", self.answer.resolvers)
        for body in (line, self.labeled, labeled + "\r\n", labeled + "\n\n", labeled + " ",
                     labeled.replace(PH, OTHER_PH), labeled.replace("example.org", "sub.example.org"),
                     labeled.replace("key1", "key2"), labeled.replace("mldsa87", "mldsa65")):
            self.fetch.return_value = body.encode()
            with self.assertRaises(ValueError):
                witness.observe(self.request)
        self.fetch.return_value = labeled.encode()
        item = witness.observe(self.request)
        self.fetch.assert_called_with("example.org", "key1", PH, exact_url=True)
        self.assertEqual(item["url"], sdpp.https_key_url("example.org", "key1", PH))
        self.assertEqual(item["record"], line)
        self.assertEqual(item["https_record"], labeled)
        self.assertEqual(item["ph"], PH)
        self.assertEqual(item["resolvers"], list(self.answer.resolvers))

    def test_only_the_dedicated_dnssec_key_can_sign(self):
        obs = witness.observe(self.request)
        data = witness.encode(obs)
        with patch.object(witness.doh, "lookup") as lookup:
            for pem in ("", sdpp.export_private_key(self.key, *witness.WITNESS),
                        sdpp.export_private_key(self.key, "sdpp.net", "pq1", "temporary")):
                with self.assertRaises(ValueError):
                    witness.sign(self.request, data, pem, "temporary")
            for change in ({"selector": "key2"}, {"observed_at": 1}, {"observed_at": int(time.time()) + 99},
                           {"url": "https://other.org/"}, {"issue": 10}, {"ph": OTHER_PH},
                           {"record": self.line.replace(PH, OTHER_PH)}, {"https_record": self.line},
                           {"https_record": self.labeled.replace(PH, OTHER_PH)},
                           {"https_record": self.labeled.replace("key1", "key2")}):
                with self.assertRaises(ValueError):
                    witness.sign(self.request, witness.encode(obs | change), self.pem, "temporary")
            lookup.assert_not_called()
            for answer in (sdpp.Answer(self.dns.txt, "insecure"), sdpp.Answer((self.line,), "secure")):
                lookup.return_value = answer
                with self.assertRaisesRegex(ValueError, "DNSSEC"):
                    witness.sign(self.request, data, self.pem, "temporary")
            lookup.assert_called_with("witness1._sdpp.sdpp.net", local_dnssec=True)

    def test_real_detached_signature_and_timestamp_requirement(self):
        data = witness.encode(witness.observe(self.request))
        with patch.object(witness.doh, "lookup", return_value=self.dns), \
                patch.object(witness.tsa.Client, "fetch", side_effect=lambda query, accept: ("test", accept(b"token"))), \
                patch.object(sdpp, "timestamp_attach", side_effect=lambda raw, *_: raw):
            raw = witness.sign(self.request, data, self.pem, "temporary")
        self.assertTrue(sdpp.verify_offline(data, sidecar=raw)[0].valid)
        self.assertFalse(sdpp.verify_offline(data + b" ", sidecar=raw)[0].valid)
        self.dns_query.return_value = self.dns
        with self.assertRaisesRegex(ValueError, "trusted timestamp"):
            witness.verify_receipt(self.request, data, raw)

    def test_verify_before_publication_and_preserve_prior_observations(self):
        obs = witness.observe(self.request)
        result = sdpp.Result(sdpp.VERIFIED_DNSSEC, "ok", *witness.WITNESS,
                             time_evidence=sdpp.TimeEvidence("trusted", 1, obs["observed_at"]))
        root = Path(self.enterContext(TemporaryDirectory()))
        with patch.object(sdpp, "verify", return_value=sdpp.Report("detached", [result], 1, 0)) as verify:
            self.dns_query.return_value = sdpp.Answer((self.line + "; na=2000000000",), "insecure", self.answer.resolvers)
            with self.assertRaisesRegex(ValueError, "differs"):
                witness.publish(root, self.request, witness.encode(obs), b"signature")
            self.assertFalse((root / self.request.path).exists())
            self.dns_query.return_value = self.answer
            witness.publish(root, self.request, witness.encode(obs), b"signature")
            verify.assert_called_with(witness.encode(obs), sidecar=b"signature", local_dnssec=True,
                                      witnesses=(), tsa_roots="public")
            with self.assertRaises(FileExistsError):
                witness.publish(root, self.request, witness.encode(obs), b"replaced")
            other = witness.Request("example.org", "key1", PH, 11)
            witness.publish(root, other, witness.encode(obs | {"issue": 11}), b"second")
            self.assertEqual((root / self.request.path).with_suffix(".json.sdpp").read_bytes(), b"signature")
            self.assertEqual((root / other.path).with_name("latest.json.sdpp").read_bytes(), b"second")

    def test_close_only_after_both_live_files_match(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "records" / "example.org" / "key1" / "9.json"
        path.parent.mkdir(parents=True)
        obs = witness.observe(self.request)
        receipt = witness.encode(obs)
        path.write_bytes(witness.encode(obs | {"ph": OTHER_PH}))
        path.with_suffix(".json.sdpp").write_bytes(b"signature")
        with patch.object(workflow, "Path", return_value=path.parents[3]), \
                patch.object(workflow, "require_approval", return_value=self.request), \
                patch.object(workflow, "api") as api, patch.object(workflow.time, "sleep"), \
                patch.object(workflow.httpx, "Client") as client:
            get = client.return_value.__enter__.return_value.get
            with self.assertRaises(ValueError):
                workflow.complete(event(), "https://example.net/")
            get.assert_not_called()
            path.write_bytes(receipt)
            get.return_value = Mock(status_code=200, content=receipt)
            with self.assertRaisesRegex(RuntimeError, "did not match"):
                workflow.complete(event(), "https://example.net/")
            api.assert_not_called()
            get.side_effect = [Mock(status_code=200, content=receipt), Mock(status_code=200, content=b"signature")]
            workflow.complete(event(), "https://example.net/")
            self.assertIn("https://example.net/records/example.org/key1/9.json.sdpp", api.call_args_list[0].args[2]["body"])
            self.assertEqual(api.call_args.args, ("PATCH", "issues/9", {"state": "closed", "state_reason": "completed"}))
