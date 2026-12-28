import base64
import copy
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, patch

import sdpp

import requests_workflow as workflow
import receipt
import submit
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
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"GITHUB_TRIGGERING_ACTOR": "reviewer"}))

    def test_worker_cannot_redirect_the_local_dispatch(self):
        plan = {"status": "prepared", "repo": "elsewhere", "workflow": "direct-witness.yml", "ref": "main",
                "inputs": {"domain": "example.org", "selector": "key1"}}
        with patch.object(submit.httpx, "post") as post, patch.object(submit.subprocess, "run") as run:
            post.return_value.json.return_value = plan
            with self.assertRaises(ValueError):
                submit.submit("example.org", "key1")
            run.assert_not_called()
            plan["repo"] = "jlavista/sdpp-witness"
            submit.submit("example.org", "key1")
            self.assertEqual(json.loads(run.call_args.kwargs["input"]), plan["inputs"])

    def test_app_is_disabled_by_default_and_must_match_the_original_actor(self):
        dispatch = {"sender": {"login": "app[bot]", "type": "Bot", "id": 42},
                    "inputs": {"domain": "example.org", "selector": "key1"}}
        env = {"GITHUB_ACTOR": "app[bot]", "GITHUB_TRIGGERING_ACTOR": "app[bot]", "GITHUB_RUN_ID": "23",
               "GITHUB_ACTOR_ID": "42", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_REPOSITORY": "jlavista/sdpp-witness",
               "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main"}
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaises(ValueError):
                workflow.require_dispatch(dispatch)
            os.environ["WITNESS_APP_BOT_ID"] = "42"
            self.assertTrue(workflow.require_dispatch(dispatch).worker)
            os.environ["GITHUB_RUN_ATTEMPT"] = "2"
            with self.assertRaises(ValueError):
                workflow.require_dispatch(dispatch)

    def test_both_maintainers_and_main_required_for_direct_runs(self):
        dispatch = {"sender": {"login": "operator", "type": "User"}, "inputs": {"domain": "example.org", "selector": "key1"}}
        env = {"GITHUB_ACTOR": "operator", "GITHUB_TRIGGERING_ACTOR": "again", "GITHUB_RUN_ID": "23",
               "GITHUB_REPOSITORY": "jlavista/sdpp-witness", "GITHUB_EVENT_NAME": "workflow_dispatch",
               "GITHUB_REF": "refs/heads/main"}
        with patch.dict(os.environ, env), patch.object(workflow, "api") as api:
            for roles in (["admin", "write"], ["triage", "maintain"]):
                api.side_effect = [{"role_name": role} for role in roles]
                with self.assertRaises(ValueError):
                    workflow.require_dispatch(dispatch)
            api.side_effect = [{"role_name": "maintain"}, {"role_name": "admin"}]
            self.assertEqual(workflow.require_dispatch(dispatch), receipt.Subject("example.org", "key1", "run-23"))
            os.environ["GITHUB_REF"] = "refs/heads/other"
            with self.assertRaises(ValueError):
                workflow.require_dispatch(dispatch)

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
        self.pub = sdpp.public_key_file(PUBLIC, "example.org", "key1").encode()
        self.key_fetch = self.enterContext(patch.object(witness.doh, "_fetch", return_value=self.pub))
        self.subject = receipt.Subject.from_issue(event()["issue"])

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

    def test_capture_binds_exact_files_and_rejects_wrong_key_before_signing(self):
        direct = receipt.Subject("example.org", "key1", "run-7")
        data = receipt.capture(direct)
        item = receipt.check(direct, data)
        self.assertEqual(item["ph_source"], "dns")
        self.assertEqual(base64.b64decode(item["public_key_base64"]), self.pub)
        self.assertEqual(base64.b64decode(item["record_base64"]), self.fetch.return_value)
        self.key_fetch.assert_called_once_with("example.org", "/.well-known/sdpp/" + sdpp.key_file_stem(PH) + ".pub",
                                               4096, 8, "SDPP public key", media_type=None, exact_url=True)
        with self.assertRaises(ValueError):
            receipt.check(self.subject, data)
        self.fetch.reset_mock()
        with self.assertRaises(ValueError):
            receipt.capture(receipt.Subject("example.org", "key1", "run-7", OTHER_PH))
        self.fetch.assert_not_called()
        for value in (self.pub.replace(b"key1", b"key2"), self.pub + b"\n", self.fetch.return_value,
                      sdpp.public_key_file(sdpp.public_key(self.key), "example.org", "key1").encode()):
            self.key_fetch.return_value = value
            with self.assertRaises(ValueError):
                receipt.capture(direct)

    def test_only_the_dedicated_dnssec_key_can_sign(self):
        data = receipt.capture(self.subject)
        obs = json.loads(data)
        with patch.object(witness.doh, "lookup") as lookup:
            for pem in ("", sdpp.export_private_key(self.key, *witness.WITNESS),
                        sdpp.export_private_key(self.key, "sdpp.net", "pq1", "temporary")):
                with self.assertRaises(ValueError):
                    receipt.sign(self.subject, data, pem, "temporary")
            for change in ({"selector": "key2"}, {"observed_at": 1}, {"observed_at": int(time.time()) + 99},
                           {"public_key_url": "https://other.org/"}, {"request": "issue-10"}, {"ph": OTHER_PH},
                           {"record": self.line.replace(PH, OTHER_PH)}, {"record_base64": "YWJj"},
                           {"public_key_base64": "YWJj"}, {"ph_source": "dns"}, {"extra": True}):
                with self.assertRaises(ValueError):
                    receipt.sign(self.subject, witness.encode(obs | change), self.pem, "temporary")
            lookup.assert_not_called()
            for answer in (sdpp.Answer(self.dns.txt, "insecure"), sdpp.Answer((self.line,), "secure")):
                lookup.return_value = answer
                with self.assertRaisesRegex(ValueError, "DNSSEC"):
                    receipt.sign(self.subject, data, self.pem, "temporary")
            lookup.assert_called_with("witness1._sdpp.sdpp.net", local_dnssec=True)

    def test_real_embedded_signature_and_timestamp_requirement(self):
        data = receipt.capture(self.subject)
        with patch.object(witness.doh, "lookup", return_value=self.dns), \
                patch.object(receipt.tsa.Client, "fetch", side_effect=lambda query, accept: ("test", accept(b"token"))), \
                patch.object(sdpp, "timestamp_attach", side_effect=lambda raw, *_, **kw: raw):
            raw = receipt.sign(self.subject, data, self.pem, "temporary")
        self.assertTrue(sdpp.verify_offline(raw, filename="test.json")[0].valid)
        self.assertFalse(sdpp.verify_offline(raw + b" ", filename="test.json")[0].valid)
        self.assertEqual(sdpp.strip_embedded(raw, filename="test.json"), data)
        self.dns_query.return_value = self.dns
        with self.assertRaisesRegex(ValueError, "trusted timestamp"):
            receipt.verify(self.subject, raw)

    def test_verify_before_publication_and_preserve_prior_observations(self):
        data = receipt.capture(self.subject)
        obs = json.loads(data)
        signed = sdpp.sign_embedded(data, *witness.WITNESS, self.key, filename="receipt.json")
        result = sdpp.Result(sdpp.VERIFIED_DNSSEC, "ok", *witness.WITNESS,
                             time_evidence=sdpp.TimeEvidence("trusted", 1, obs["observed_at"]))
        root = Path(self.enterContext(TemporaryDirectory()))
        with patch.object(sdpp, "verify", return_value=sdpp.Report("json", [result], 1, 0)) as verify:
            self.dns_query.return_value = sdpp.Answer((self.line + "; na=2000000000",), "insecure", self.answer.resolvers)
            with self.assertRaisesRegex(ValueError, "differs"):
                receipt.publish(root, self.subject, signed)
            self.assertFalse((root / self.subject.path).exists())
            self.dns_query.return_value = self.answer
            receipt.publish(root, self.subject, signed)
            verify.assert_called_with(signed, filename="observation.json", local_dnssec=True,
                                      witnesses=(), tsa_roots="public")
            with self.assertRaises(FileExistsError):
                receipt.publish(root, self.subject, signed)
            self.assertEqual((root / self.subject.path).read_bytes(), signed)
            self.assertEqual(list((root / self.subject.path).parent.iterdir()), [root / self.subject.path])
            (root / self.request.path).with_name("11.json").write_bytes(b"historical")
            with self.assertRaises(FileExistsError):
                receipt.Subject("example.org", "key1", "issue-11", PH).check_unused(root)

    def test_close_only_after_signed_live_file_matches_and_verifies(self):
        path = Path(self.enterContext(TemporaryDirectory())) / self.subject.path
        path.parent.mkdir(parents=True)
        url = "https://jlavista.github.io/sdpp-witness/"
        path.write_bytes(b"signed")
        with patch.object(workflow, "Path", return_value=path.parents[3]), \
                patch.object(workflow, "require_approval", return_value=self.request), \
                patch.object(workflow, "api") as api, patch.object(workflow.time, "sleep"), \
                patch.object(receipt, "verify") as verify, \
                patch.object(workflow.httpx, "Client") as client:
            get = client.return_value.__enter__.return_value.get
            get.return_value = Mock(status_code=200, content=b"stale")
            with self.assertRaisesRegex(RuntimeError, "did not match"):
                workflow.complete(event(), url)
            verify.assert_not_called()
            get.return_value = Mock(status_code=200, content=b"signed")
            verify.side_effect = ValueError("invalid")
            with self.assertRaises(ValueError):
                workflow.complete(event(), url)
            api.assert_not_called()
            verify.side_effect = None
            workflow.complete(event(), url)
            self.assertIn(url + "records/example.org/key1/issue-9.json", api.call_args_list[0].args[2]["body"])
            self.assertEqual(api.call_args.args, ("PATCH", "issues/9", {"state": "closed", "state_reason": "completed"}))
