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
            for extra in ({"url": "https://evil.example/"}, {"expected_ph": PH}):
                with self.assertRaises(ValueError):
                    workflow.require_dispatch(dispatch | {"inputs": dispatch["inputs"] | extra})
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
    def test_historical_files_are_not_current_evidence(self):
        root = Path(__file__).parent / "public"
        folder = root / "records" / "verysimpleprovenance.org" / "key1"
        for path in (root / "examples" / "observation.json", folder / "1.json", folder / "run-52316365442.json"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                receipt.verify(self.subject, path.read_bytes())
        self.dns_query.assert_not_called()

    @classmethod
    def setUpClass(cls):
        cls.request = witness.Request.from_issue(event()["issue"])
        cls.line = sdpp.dns_txt_record(PUBLIC)
        cls.body = sdpp.https_key_file(PUBLIC, "example.org", "key1").encode()
        cls.revoked = sdpp.https_revocation_file("example.org", "key1").encode()
        cls.answer = sdpp.Answer((cls.line,), "insecure", ("google", "cloudflare", "quad9"))
        cls.key = sdpp.generate_key()
        cls.pem = sdpp.export_private_key(cls.key, *witness.WITNESS, "temporary")
        cls.dns = sdpp.Answer((sdpp.dns_txt_record(sdpp.public_key(cls.key)),), "secure")

    def setUp(self):
        self.dns_query = self.enterContext(patch.object(witness.doh, "agreement", return_value=self.answer))
        self.fetch = self.enterContext(patch.object(witness.doh, "fetch_https_key", return_value=self.body))
        self.subject = receipt.Subject.from_issue(event()["issue"])
        self.now = int(time.time())

    def signed(self, body=None, **opts):
        opts.setdefault("source", self.request.url)
        opts.setdefault("time", self.now)
        return sdpp.sign_embedded(body or self.body, *witness.WITNESS, self.key, filename="test.json", **opts)

    def report(self, offset=0, status=sdpp.VERIFIED_DNSSEC, binding="json"):
        result = sdpp.Result(status, "test", *witness.WITNESS, time=self.now,
                             time_evidence=sdpp.TimeEvidence("trusted", 1, self.now + offset))
        return sdpp.Report(binding, [result], 1, 0)

    def test_dns_must_qualify_before_contacting_the_publisher(self):
        for a in (sdpp.Answer((self.line,), "secure"), sdpp.Answer((), "indeterminate", problem="disagreement"),
                  sdpp.Answer((self.line,), "insecure", ("google", "google", "quad9")),
                  sdpp.Answer((self.line.replace(PH, OTHER_PH),), "insecure", self.answer.resolvers),
                  sdpp.Answer((self.body.decode(),), "insecure", self.answer.resolvers),
                  sdpp.Answer((self.line + "; na=1",), "insecure", self.answer.resolvers)):
            self.dns_query.return_value = a
            with self.subTest(answer=a), self.assertRaises(ValueError):
                receipt.capture(self.subject)
        self.fetch.assert_not_called()

    def test_exact_https_including_retirement_cutoff(self):
        cutoff = self.now + 86400
        line = sdpp.dns_txt_record(PUBLIC, cutoff)
        body = sdpp.https_key_file(PUBLIC, "example.org", "key1", cutoff).encode()
        self.dns_query.return_value = sdpp.Answer((line,), "insecure", self.answer.resolvers)
        for malformed in (line.encode(), body[:-1], body[:-1] + b"\r\n", body + b"\n", body + b" ",
                          body.replace(PH.encode(), OTHER_PH.encode()), body.replace(b"mldsa87", b"mldsa65"),
                          body.replace(b'"s":', b'"s":"key1","s":'), self.signed(body)):
            self.fetch.return_value = malformed
            with self.assertRaises(sdpp.FormatError):
                receipt.capture(self.subject)
        self.fetch.return_value = body
        captured = receipt.capture(self.subject)
        self.fetch.assert_called_with("example.org", "key1", PH, exact_url=True)
        self.assertEqual(captured.body, body)
        self.assertEqual(json.loads(captured.diagnostics)["dns"], line)

    def test_different_valid_records_are_unsigned_conflicts(self):
        for body in (self.revoked, self.body.replace(b"key1", b"key2"), self.body.replace(b"example.org", b"other.org"),
                     self.body.replace(b"mldsa87", b"future"), sdpp.https_key_file(self.key, "example.org", "key1").encode(),
                     sdpp.https_key_file(PUBLIC, "example.org", "key1", self.now + 60).encode()):
            self.fetch.return_value = body
            with self.assertRaises(receipt.Conflict):
                receipt.capture(self.subject)
        self.assertTrue(all(call.args == ("example.org", "key1", PH) for call in self.fetch.call_args_list))

    def test_revocation_needs_approved_original_and_unanimous_dns(self):
        direct = receipt.Subject("example.org", "key1", "run-7")
        self.dns_query.return_value = sdpp.Answer((sdpp.revocation_txt_record(),), "insecure", self.answer.resolvers)
        with self.assertRaisesRegex(ValueError, "original full ph"):
            receipt.capture(direct)
        self.fetch.assert_not_called()
        self.dns_query.assert_called_with("key1._sdpp.example.org", unanimous_revocation=True)
        with self.assertRaises(receipt.Conflict):
            receipt.capture(self.subject)
        self.fetch.return_value = self.revoked
        self.assertEqual(receipt.capture(self.subject).body, self.revoked)
        self.fetch.assert_called_with("example.org", "key1", PH, exact_url=True)
        signed = self.signed(self.revoked)
        with self.assertRaisesRegex(ValueError, "approved original"):
            receipt.verify(direct, signed)
        with patch.object(sdpp, "verify", return_value=self.report()):
            result = receipt.verify(self.subject, signed)
        self.assertIsNone(result.key.ph)
        self.assertEqual(receipt.check_current(self.subject, result), "revoked")

    def test_only_the_dedicated_dnssec_key_can_sign(self):
        data = receipt.capture(self.subject)
        obs = json.loads(data.diagnostics)
        with patch.object(witness.doh, "lookup") as lookup:
            for pem in ("", sdpp.export_private_key(self.key, *witness.WITNESS),
                        sdpp.export_private_key(self.key, "sdpp.net", "pq1", "temporary")):
                with self.assertRaises(ValueError):
                    receipt.sign(self.subject, data, pem, "temporary")
            for change in ({"observed_at": 1}, {"observed_at": self.now + 99}, {"request": "issue-10"},
                           {"dns": self.line.replace(PH, OTHER_PH)}, {"resolvers": ["google"] * 3}, {"extra": True}):
                with self.assertRaises(ValueError):
                    bad = receipt.Capture(data.body, json.dumps(obs | change, sort_keys=True).encode())
                    receipt.sign(self.subject, bad, self.pem, "temporary")
            with self.assertRaises(receipt.Conflict):
                receipt.sign(self.subject, receipt.Capture(self.revoked, data.diagnostics), self.pem, "temporary")
            lookup.assert_not_called()
            for answer in (sdpp.Answer(self.dns.txt, "insecure"), sdpp.Answer((self.line,), "secure")):
                lookup.return_value = answer
                with self.assertRaisesRegex(ValueError, "DNSSEC"):
                    receipt.sign(self.subject, data, self.pem, "temporary")
            lookup.assert_called_with("witness1._sdpp.sdpp.net", local_dnssec=True)

    def test_no_signing_after_dns_change_or_slow_witness_key_lookup(self):
        data = receipt.capture(self.subject)
        when = json.loads(data.diagnostics)["observed_at"]
        self.dns_query.return_value = sdpp.Answer((self.line + "; na=2000000000",), "insecure", self.answer.resolvers)
        with patch.object(sdpp, "sign_embedded") as sign:
            with self.assertRaises(receipt.Conflict):
                receipt.sign(self.subject, data, self.pem, "temporary")
            self.dns_query.return_value = self.answer
            with patch.object(receipt.time, "time", return_value=when) as now:
                def slow(*_):
                    now.return_value = when + 301
                    return self.key
                with patch.object(witness, "witness_key", side_effect=slow), self.assertRaisesRegex(ValueError, "expired"):
                    receipt.sign(self.subject, data, self.pem, "temporary")
            sign.assert_not_called()

    def test_real_embedded_signature_and_timestamp_requirement(self):
        data = receipt.capture(self.subject)
        with patch.object(witness.doh, "lookup", return_value=self.dns), \
                patch.object(receipt.tsa.Client, "fetch", side_effect=lambda query, accept: ("test", accept(b"token"))), \
                patch.object(sdpp, "timestamp_attach", side_effect=lambda raw, *_, **kw: raw):
            raw = receipt.sign(self.subject, data, self.pem, "temporary")
        self.assertTrue(sdpp.verify_offline(raw, filename="test.json")[0].valid)
        self.assertFalse(sdpp.verify_offline(raw + b" ", filename="test.json")[0].valid)
        self.assertEqual(sdpp.strip_embedded(raw, filename="test.json"), data.body)
        self.assertNotIn(b"observed_at", raw)
        self.assertEqual(sdpp.parse_record(sdpp.parse_sidecar(sdpp.extract_embedded(raw, "test.json").payload)[0]).source,
                         self.request.url)
        self.dns_query.return_value = self.dns
        with self.assertRaisesRegex(ValueError, "trusted timestamp"):
            receipt.verify(self.subject, raw)

    def test_witness_verification_is_separate_and_requires_exact_source_binding_identity_and_time(self):
        raw = self.signed()
        with patch.object(sdpp, "verify") as verify:
            for bad in (self.signed(source=None), self.signed(source=self.request.url.replace(".json", ".txt")),
                        self.signed(source=self.request.url + "?x"), self.signed(self.body[:-1]), self.signed(raw),
                        sdpp.sign_embedded(self.body, "other.org", "witness1", self.key,
                                           source=self.request.url, filename="test.json"),
                        self.signed(self.body.replace(b"key1", b"key2")), raw.replace(b"example.org", b"example.net")):
                with self.assertRaises(ValueError):
                    receipt.verify(self.subject, bad)
            verify.assert_not_called()
            for bad in (self.report(601), self.report(-601), self.report(binding="detached"),
                        self.report(status=sdpp.VERIFIED_DNS)):
                verify.return_value = bad
                with self.assertRaises(ValueError):
                    receipt.verify(self.subject, raw)
            verify.return_value = self.report(600)
            result = receipt.verify(self.subject, raw)
            self.assertEqual(result.source, self.request.url)
            self.dns_query.assert_not_called()
            self.fetch.assert_not_called()
            self.dns_query.return_value = sdpp.Answer((sdpp.revocation_txt_record(),), "insecure", self.answer.resolvers)
            with self.assertRaisesRegex(ValueError, "revokes"):
                receipt.check_current(self.subject, result)

    def test_verify_before_publication_and_preserve_prior_observations(self):
        data = receipt.capture(self.subject)
        self.now = json.loads(data.diagnostics)["observed_at"]
        signed = self.signed()
        root = Path(self.enterContext(TemporaryDirectory(dir=".")))
        with patch.object(sdpp, "verify", return_value=self.report()) as verify:
            with self.assertRaisesRegex(ValueError, "did not match this capture"):
                receipt.publish(root, self.subject, self.signed(self.revoked), data)
            self.dns_query.return_value = sdpp.Answer((self.line + "; na=2000000000",), "insecure", self.answer.resolvers)
            with self.assertRaisesRegex(ValueError, "differs"):
                receipt.publish(root, self.subject, signed, data)
            self.assertFalse((root / self.subject.path).exists())
            self.dns_query.return_value = self.answer
            receipt.publish(root, self.subject, signed, data)
            verify.assert_called_with(signed, filename="publisher.json", local_dnssec=True,
                                      witnesses=(), tsa_roots="public")
            with self.assertRaises(FileExistsError):
                receipt.publish(root, self.subject, signed, data)
            self.assertEqual((root / self.subject.path).read_bytes(), signed)
            self.assertEqual(list((root / self.subject.path).parent.iterdir()), [root / self.subject.path])
            (root / self.request.path).with_name("11.json").write_bytes(b"historical")
            with self.assertRaises(FileExistsError):
                receipt.Subject("example.org", "key1", "issue-11", PH).check_unused(root)

    def test_close_only_after_signed_live_file_matches_and_verifies(self):
        path = Path(self.enterContext(TemporaryDirectory(dir="."))) / self.subject.path
        path.parent.mkdir(parents=True)
        url = "https://jlavista.github.io/sdpp-witness/"
        path.write_bytes(b"signed")
        with patch.object(workflow, "Path", return_value=path.parents[3]), \
                patch.object(workflow, "require_approval", return_value=self.request), \
                patch.object(workflow, "api") as api, patch.object(workflow.time, "sleep"), \
                patch.object(receipt, "verify") as verify, patch.object(receipt, "check_current") as current, \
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
            current.side_effect = ValueError("publisher changed")
            with self.assertRaises(ValueError):
                workflow.complete(event(), url)
            api.assert_not_called()
            current.side_effect = None
            workflow.complete(event(), url)
            self.assertIn(url + "records/example.org/key1/issue-9.json", api.call_args_list[0].args[2]["body"])
            self.assertEqual(api.call_args.args, ("PATCH", "issues/9", {"state": "closed", "state_reason": "completed"}))
