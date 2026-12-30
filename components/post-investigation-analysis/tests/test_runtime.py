import json
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

COMPONENT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(COMPONENT / "runtime"), str(COMPONENT / "lambda_src")]


class ConfigurationTests(unittest.TestCase):
    def test_missing_kb_defers_without_aws_or_evidence(self):
        import server

        with patch.dict("os.environ", {"REPORT_ONLY": "false"}), patch.dict(sys.modules, {"kb": Mock()}), patch("boto3.client") as aws:
            sys.modules["kb"].KB.from_env.return_value = None
            with self.assertRaises(server.Deferred):
                server.invoke({})
            aws.assert_not_called()


JOB = {"deployment": "dev", "region": "us-east-1", "cluster": "example",
       "investigationId": "inv1", "incidentId": "P12345", "accessPoint": "fsap-123",
       "attempt": "attempt1", "receiptKey": "receipt", "analysisId": "run1"}
REF = {"locator": "s3://audit/file", "position": "lines 1-4"}
ROWS = [{**REF, "text": "Service timeout observed. Verified rollback restored service.\n" + "Authorization: " + "Bearer " + "SAMPLE_NOT_FOR_EXPORT"}]
ENTRY = {"kind": "actual_action", "actor": "sre", "outcome": "worked",
         "description": "The verified rollback restored service.", "citations": [1]}
SOLUTION = {"title": "Revert invalid routing", "service": "router", "rootCause": "Bad route",
            "symptoms": ["Timeouts"], "resolutionSteps": ["Revert the route"], "labels": [],
            "citations": [1]}
DRAFT = {"summary": "Route change investigated.", "citations": [1], "entries": [ENTRY],
         "decision": {"kind": "publish", "solution": SOLUTION, "rationale": "Verified rollback.",
                      "citations": [1]}}


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        import analysis
        self.module = analysis
        self.bedrock = Mock()
        self.kb = Mock()
        self.kb.search.return_value = []

    def draft(self, value):
        self.bedrock.converse.return_value = {
            "stopReason": "tool_use", "output": {"message": {"content": [
                {"toolUse": {"name": "submit_draft", "input": value}}]}}}
        return self.module.propose(ROWS, self.kb, self.bedrock)

    def test_model_sees_redacted_numbered_data_not_job_authority(self):
        proposal = self.draft(DRAFT)
        self.assertNotIn("SAMPLE_NOT_FOR_EXPORT", str(self.bedrock.converse.call_args))
        self.assertNotIn("SAMPLE_NOT_FOR_EXPORT", str(self.kb.search.call_args))
        self.assertNotIn(REF["locator"], str(self.bedrock.converse.call_args))
        self.assertEqual(proposal["refs"], [REF])
        self.assertNotIn("Service timeout observed", json.dumps(proposal))
        self.assertEqual(self.bedrock.converse.call_args.kwargs["modelId"],
                         "us.anthropic.claude-haiku-5-5")

    def test_untrusted_citations_outcomes_extra_fields_and_reuse_are_rejected(self):
        for value in [dict(DRAFT, citations=[2]), dict(DRAFT, analysisId="replacement"),
                      dict(DRAFT, entries=[dict(ENTRY, kind="finding")]),
                      dict(DRAFT, entries=[dict(ENTRY, citations=[0])]),
                      dict(DRAFT, decision=dict(DRAFT["decision"], solution=dict(SOLUTION, citations=[99]))),
                      dict(DRAFT, decision={"kind": "reuse", "candidate": 1,
                                            "rationale": "guess", "citations": [1]})]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.draft(value)

    def test_reuse_only_active_exact_candidate_revision(self):
        self.kb.search.return_value = [{"id": "sol1", "revision": 3}]
        full = dict(SOLUTION, title="password=private-value", referenceLinks=[], evidenceRefs=[REF])
        del full["citations"]
        self.kb.get_solution.return_value = {"id": "sol1", "revision": 3, "status": "active", "solution": full}
        proposal = self.draft(dict(DRAFT, decision={"kind": "reuse", "candidate": 1,
                                                    "rationale": "Same fix", "citations": [1]}))
        self.assertEqual(proposal["candidates"], [{"solutionId": "sol1", "revision": 3}])
        self.assertNotIn("private-value", str(self.bedrock.converse.call_args))
        self.kb.get_solution.assert_called_once_with("sol1")
        self.kb.get_solution.return_value["status"] = "archived"
        with self.assertRaises(ValueError):
            self.draft(proposal["draft"])

    def test_personal_addresses_and_untrusted_links_do_not_enter_checkpoint(self):
        value = "Contact engineer@example.invalid. Details at https://example.invalid/private/123"
        proposal = self.draft(dict(DRAFT, summary=value))
        self.assertNotIn("example.invalid", proposal["draft"]["summary"])

    def test_model_output_is_redacted_before_checkpoint(self):
        proposal = self.draft(dict(DRAFT, summary="token=sample-secret"))
        self.assertNotIn("sample-secret", json.dumps(proposal))


class ReportModeTests(unittest.TestCase):
    def test_default_report_does_not_construct_a_kb_client(self):
        import server
        with patch.dict("os.environ", {"AUDIT_BUCKET": "audit"}, clear=True), \
                patch.dict(sys.modules, {"kb": None, "jobs": Mock(), "evidence": Mock()}), \
                patch("boto3.client"), patch.object(server, "process", return_value="reported", create=True) as process:
            self.assertEqual(server.invoke(JOB), "reported")
            self.assertIsNone(process.call_args.kwargs["kb"])


class Storage:
    def __init__(self):
        self.objects = {}
        self.race = None

    def list_objects_v2(self, Bucket, Prefix, MaxKeys):
        assert MaxKeys == 1
        return {"Contents": [{"Key": key} for key in sorted(self.objects) if key.startswith(Prefix)][:1]}

    def get_object(self, Bucket, Key):
        from botocore.exceptions import ClientError
        from io import BytesIO
        if Key not in self.objects:
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "GetObject")
        return {"Body": BytesIO(self.objects[Key])}

    def put_object(self, Bucket, Key, Body, IfNoneMatch, ContentType):
        from botocore.exceptions import ClientError
        assert IfNoneMatch == "*"
        if self.race:
            self.objects[Key] = self.race(Body)
        if Key in self.objects:
            raise ClientError({"Error": {"Code": "PreconditionFailed"}}, "PutObject")
        self.objects[Key] = Body


class CommitTests(unittest.TestCase):
    def setUp(self):
        from server import process
        self.process = process
        self.s3 = Storage()
        self.verify = Mock(return_value={"verified": True})
        self.collect = Mock(return_value=ROWS)
        self.model = Mock()
        self.kb = Mock()
        self.kb.exists.return_value = False
        self.kb.search.return_value = []
        self.kb.publish.return_value = {"id": "sol2", "revision": 1}
        self.kb.record.return_value = {k: JOB[k] for k in ("analysisId", "incidentId", "investigationId")}

    def call(self, report=False, draft=DRAFT):
        self.model.converse.return_value = {"stopReason": "tool_use", "output": {"message": {"content": [
            {"toolUse": {"name": "submit_draft", "input": draft}}]}}}
        return self.process(JOB, s3=self.s3, bucket="audit", kb=None if report else self.kb,
                            verify=self.verify, collect=self.collect, model_factory=lambda: self.model)

    def test_report_only_durable_readback_without_second_model_call(self):
        none = dict(DRAFT, decision={"kind": "no_confirmed_match"})
        expect = {"analysisId": "run1", "status": "reported"}
        self.assertEqual(self.call(report=True, draft=none), expect)
        report = json.loads(self.s3.objects["_boundary-analysis/reports/run1.json"])
        self.assertEqual(report["conclusion"], "no_confirmed_match")
        self.assertNotIn("match", report)
        self.assertEqual(report["entries"][0]["evidenceRefs"], [REF])
        self.assertEqual(self.call(report=True), expect)
        self.assertEqual(self.verify.call_count, 2)
        self.collect.assert_called_once_with(JOB, self.verify.return_value)
        self.model.converse.assert_called_once()

    def test_cannot_claim_a_working_fix_from_gaps_and_unverified_mentions(self):
        self.collect.return_value = [{**REF, "text": "Source mentions (context and outcome unverified): rollout undo"}]
        with self.assertRaises(ValueError):
            self.call()
        self.kb.publish.assert_not_called()
        self.assertFalse(self.s3.objects)

    def test_failed_durable_report_write_does_not_acknowledge(self):
        self.s3.put_object = Mock(side_effect=PermissionError())
        with self.assertRaises(PermissionError):
            self.call(report=True, draft=dict(DRAFT, decision={"kind": "no_confirmed_match"}))
        self.assertFalse(self.s3.objects)

    def test_report_rejects_model_publish_directive(self):
        with self.assertRaises(ValueError):
            self.call(report=True)
        self.assertFalse(self.s3.objects)

    def test_receipt_rejection_and_denied_evidence_cannot_trigger_inference(self):
        self.verify.side_effect = ValueError()
        with self.assertRaises(ValueError):
            self.call()
        self.collect.assert_not_called()
        self.verify.side_effect = None
        self.collect.side_effect = PermissionError()
        with self.assertRaises(PermissionError):
            self.call()
        self.model.converse.assert_not_called()
        self.kb.publish.assert_not_called()

    def test_reuse_records_exact_hydrated_revision_without_publishing(self):
        self.kb.search.return_value = [{"id": "sol1"}]
        full = {k: v for k, v in SOLUTION.items() if k != "citations"}
        self.kb.get_solution.return_value = {"id": "sol1", "revision": 7, "status": "active",
                                            "solution": dict(full, referenceLinks=[], evidenceRefs=[REF])}
        self.call(draft=dict(DRAFT, decision={"kind": "reuse", "candidate": 1, "rationale": "Verified", "citations": [1]}))
        self.kb.publish.assert_not_called()
        self.assertEqual(self.kb.record.call_args.args[1]["match"], {
            "solutionId": "sol1", "revision": 7, "rationale": "Verified", "evidenceRefs": [REF]})

    def test_retry_after_publication_uses_identical_intent_and_separate_keys(self):
        self.kb.record.side_effect = [TimeoutError(), self.kb.record.return_value]
        with self.assertRaises(TimeoutError):
            self.call()
        self.assertEqual(len(self.s3.objects), 1)
        self.assertEqual(self.call(), {"analysisId": "run1", "status": "recorded"})
        self.kb.exists.return_value = True
        self.call()
        self.assertEqual(self.kb.publish.call_args_list[0], self.kb.publish.call_args_list[1])
        self.assertEqual(self.kb.record.call_args_list[0], self.kb.record.call_args_list[1])
        self.assertNotEqual(self.kb.record.call_args.args[-1], self.kb.publish.call_args.args[-1])
        self.assertEqual(self.kb.record.call_args.args[1]["match"]["solutionId"], "sol2")
        self.model.converse.assert_called_once()

    def test_racing_writer_publishes_only_the_winning_checkpoint(self):
        def winner(body):
            intent = json.loads(body)
            intent["proposal"]["draft"]["decision"] = {"kind": "no_confirmed_match"}
            intent["proposal"]["draft"]["summary"] = "Winning decision"
            return json.dumps(intent).encode()
        self.s3.race = winner
        self.call()
        self.kb.publish.assert_not_called()
        self.assertEqual(self.kb.record.call_args.args[1]["summary"], "Winning decision")

    def test_missing_commit_confirmation_is_not_success(self):
        self.kb.record.return_value = None
        with self.assertRaises(ValueError):
            self.call()


class HttpTests(unittest.TestCase):
    def setUp(self):
        import server
        from threading import Thread
        self.http = server.RuntimeServer(("127.0.0.1", 0), server.Handler)
        self.thread = Thread(target=self.http.serve_forever, kwargs={"poll_interval": 0.01})
        self.thread.start()

    def tearDown(self):
        self.http.shutdown()
        self.thread.join()
        self.http.server_close()

    def request(self, method, path, body=None):
        from http.client import HTTPConnection
        conn = HTTPConnection(*self.http.server_address, timeout=3)
        try:
            conn.request(method, path, body=body, headers={"Content-Type": "application/json"})
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def test_health_and_success(self):
        import server
        status, data = self.request("GET", "/ping")
        self.assertEqual((status, data["status"]), (200, "Healthy"))
        result = {"analysisId": "run1", "status": "reported"}
        with patch.object(server, "invoke", return_value=result) as invoke:
            self.assertEqual(self.request("POST", "/invocations", json.dumps(JOB)), (200, result))
            invoke.assert_called_once_with(JOB)

    def test_bad_json_oversize_and_safe_runtime_failure(self):
        import server
        with patch.object(server, "invoke", side_effect=RuntimeError("sensitive content")) as invoke:
            for body, expected in [("oops", 400), ('{"a":1,"a":2}', 400), ("x" * 20000, 413)]:
                self.assertEqual(self.request("POST", "/invocations", body)[0], expected)
            invoke.assert_not_called()
            status, data = self.request("POST", "/invocations", "{}")
            self.assertGreaterEqual(status, 500)
            self.assertNotIn("sensitive content", str(data))
            self.assertEqual(self.request("GET", "/other")[0], 404)
