"""Only mocked I/O: exercise projection, provenance and exact read scope."""
import hashlib
import io
import json
import os
import time
import unittest
from unittest.mock import Mock, patch


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


class IncidentTests(unittest.TestCase):
    def test_linked_incident_read_only_no_raw_strings(self):
        import evidence
        pages = {
            "": {"incident": {"id": "P123", "status": "resolved", "title": "OOMKilled: private"}},
            "/notes": {"notes": [{"content": "private oc rollout restart deployment/app"}]},
            "/alerts?limit=8": {"alerts": [{"summary": "CrashLoopBackOff private", "body": {"details": "private"}}], "more": False},
            "/log_entries?limit=8": {"log_entries": [{"type": "acknowledge_log_entry", "agent": "private"}], "more": False},
        }
        def serve(request, timeout):
            self.assertEqual(request.get_method(), "GET")
            self.assertEqual(request.get_header("Authorization"), "Bearer dummy")
            base = "https://api.pagerduty.com/incidents/P123"
            self.assertTrue(request.full_url.startswith(base))
            return io.BytesIO(encoded(pages.pop(request.full_url[len(base):])))
        secret = Mock()
        secret.get_secret_value.return_value = {"SecretString": json.dumps({"access_token": "dummy", "expires_at": int(time.time()) + 3600})}
        with patch.dict(os.environ, {"PD_SECRET_ARN": "dedicated"}), patch("boto3.client", return_value=secret), patch("evidence.build_opener") as opener:
            opener.return_value.open.side_effect = serve
            rows = evidence._incident("P123", "us-east-1")
        self.assertFalse(pages)
        secret.get_secret_value.assert_called_once_with(SecretId="dedicated")
        for row in rows:
            self.assertEqual(set(row), {"locator", "position", "text"})
        serialized = json.dumps(rows)
        for value in ("private", "dummy", "deployment/app"):
            self.assertNotIn(value, serialized)
        for value in ("resolved", "OOMKilled", "CrashLoopBackOff", "rollout restart", "acknowledge_log_entry"):
            self.assertIn(value, serialized)


class CollectionTests(unittest.TestCase):
    def setUp(self):
        self.a = "00000000-0000-4000-8000-000000000001"
        ap = "fsap-0000abcd"
        self.prefix = f"_boundary-close/evidence/{ap}/attempts/{self.a}/"
        self.uri = "s3://audit/" + self.prefix
        self.job = {"deployment": "dev", "region": "us-east-1", "cluster": "c1", "investigationId": "inv1",
                    "incidentId": "P1", "accessPoint": ap, "attempt": self.a, "analysisId": "a1",
                    "receiptKey": f"_boundary-close/{ap}/{self.a}.json"}
        self.common = {"attempt_id": self.a, "access_point_id": ap, "seal": self.a, "request_token": self.a, "schema_version": 2}
        self.note = b"secret customtoken\npossible CrashLoopBackOff private\n"
        entries = [{"key": ".bash_history", "length": 2, "sha256": digest(b"ls")},
                   {"key": "workspace/notes.txt", "length": len(self.note), "sha256": digest(self.note)}]
        self.manifest = dict(self.common, kind="close_source_manifest", cluster_id="c1", investigation_id="inv1",
                             file_count=2, entries=entries, manifest_sha256=digest(encoded(entries)))
        self.proof = dict(self.common, kind="close_verification", deployment="dev", assurance="observed-quiescence",
                          manifest_sha256=digest(encoded(entries)), destination_uri_sha256=digest((self.uri+"workspace/").encode()),
                          version_ids_in_manifest_order=["history-version", "note-version"], source_sha256=digest(encoded(self.manifest)))
        self.receipt = dict(self.common, status="verified", cleanup_complete=True, assurance="observed-quiescence", deployment="dev",
                            cluster_id="c1", investigation_id="inv1", manifest_sha256=self.proof["manifest_sha256"],
                            object_versions=2, workspace_uri_sha256=self.proof["destination_uri_sha256"],
                            manifest_ref=self.uri+"source-manifest.json", verification_ref=self.uri+"verification.json")
        self.status = {"kind": "close_status", "schema_version": 1, "cluster_id": "c1", "investigation_id": "inv1",
                       "status": "completed", "attempt_id": self.a, "access_point_id": ap, "request_token": self.a,
                       "receipt_key": self.job["receiptKey"], "verification_sha256": digest(encoded(self.proof))}
        self.calls = []
        self.s3 = Mock(spec_set=["get_object"])
        self.s3.get_object.side_effect = self.get_object
        self.env = patch.dict(os.environ, {"AUDIT_BUCKET": "audit", "DEPLOYMENT": "dev", "AWS_REGION": "us-east-1"})
        self.env.start()
        self.addCleanup(self.env.stop)

    def get_object(self, Bucket, Key, VersionId=None):
        self.calls.append((Bucket, Key, VersionId))
        objects = {"_boundary-close/status/c1/inv1.json": encoded(self.status),
                   self.prefix+"source-manifest.json": encoded(self.manifest), self.prefix+"verification.json": encoded(self.proof)}
        if Key in (self.prefix + "workspace/workspace/notes.txt", self.prefix + "workspace/notes.txt") and VersionId == "note-version":
            return {"VersionId": VersionId, "Body": io.BytesIO(self.note)}
        return {"Body": io.BytesIO(objects[Key])}

    def collect(self):
        import evidence
        with patch("boto3.client", return_value=self.s3) as client, patch("evidence._incident", return_value=[]) as pd:
            rows = evidence.collect(self.job, self.receipt)
            client.assert_called_once_with("s3", region_name="us-east-1")
            pd.assert_called_once_with("P1", "us-east-1")
            return rows

    def test_versioned_notes_only_and_explicit_unmapped_transcript(self):
        rows = self.collect()
        text = json.dumps(rows)
        self.assertIn("CrashLoopBackOff", text)
        self.assertIn("line 2", text)
        self.assertIn("mapping", text)
        for forbidden in ("private", "customtoken", ".bash_history"):
            self.assertNotIn(forbidden, text)
        self.assertEqual(len(self.calls), 4)
        self.assertTrue(all(bucket == "audit" for bucket, _, _ in self.calls))
        self.assertEqual(self.calls[-1], ("audit", self.prefix + "workspace/workspace/notes.txt", "note-version"))

    def rebind_manifest(self):
        checksum = digest(encoded(self.manifest["entries"]))
        self.manifest["manifest_sha256"] = self.receipt["manifest_sha256"] = self.proof["manifest_sha256"] = checksum
        self.proof["source_sha256"] = digest(encoded(self.manifest))
        self.status["verification_sha256"] = digest(encoded(self.proof))

    def test_no_implicit_expansion_for_history_credentials_payloads_or_traversal(self):
        for path in (".kube/config", "../workspace/notes.txt", ".config/ocm/ocm.json", "payload.json", "notes.txt.bak"):
            with self.subTest(path=path):
                self.calls.clear()
                self.manifest["entries"][1]["key"] = path
                self.rebind_manifest()
                self.assertIn("no approved responder notes", str(self.collect()))
                self.assertEqual(len(self.calls), 3)

    def test_close_finalizer_root_notes_fixture_is_an_exact_approved_key_too(self):
        self.manifest["entries"][1]["key"] = "notes.txt"
        self.rebind_manifest()
        self.assertIn("CrashLoopBackOff", str(self.collect()))
        self.assertEqual(self.calls[-1], ("audit", self.prefix + "workspace/notes.txt", "note-version"))

    def test_oversize_notes_skipped_without_fetch(self):
        self.manifest["entries"][1]["length"] = 65537
        self.rebind_manifest()
        self.assertIn("exceed the read limit", str(self.collect()))
        self.assertEqual(len(self.calls), 3)

    def test_foreign_bucket_or_attempt_rejected_before_any_get(self):
        import evidence
        self.receipt["manifest_ref"] = "s3://foreign/evidence.json"
        with self.assertRaisesRegex(evidence.EvidenceError, "provenance_mismatch"):
            self.collect()
        self.assertEqual(self.calls, [])

    def test_tampered_proof_manifest_or_file_fails_closed(self):
        import evidence
        for stage in ("verification", "manifest", "notes"):
            with self.subTest(stage=stage):
                if stage == "verification":
                    self.proof["deployment"] = "foreign"
                elif stage == "manifest":
                    self.proof["deployment"] = "dev"
                    self.manifest["cluster_id"] = "foreign"
                else:
                    self.manifest["cluster_id"] = "c1"
                    self.note = self.note.replace(b"secret", b"public")
                with self.assertRaisesRegex(evidence.EvidenceError, "provenance_mismatch"):
                    self.collect()

    def test_read_failure_is_not_an_absence_gap(self):
        import evidence
        self.s3.get_object.side_effect = OSError("sensitive backend diagnostic")
        with self.assertRaisesRegex(evidence.EvidenceError, "^s3_read_failed$"):
            self.collect()

    def test_session_or_payload_locators_supplied_by_job_are_not_used(self):
        self.job.update(sessionId="private-session", payloadBucket="private-bedrock-bucket")
        self.assertNotIn("private-", str(self.collect()))

    def test_citation_identifies_verified_bytes_after_latest_version_changes(self):
        rows = self.collect()
        projected = next(row for row in rows if "CrashLoopBackOff" in row["text"])
        self.assertIn(digest(self.note), projected["position"])


class IncidentFailureTests(unittest.TestCase):
    def test_invalid_id_never_fetches(self):
        import evidence
        with patch("boto3.client") as aws, self.assertRaisesRegex(evidence.EvidenceError, "invalid_incident_id"):
            evidence._incident("../P2", "us-east-1")
        aws.assert_not_called()

    def test_expired_secret_or_remote_failure_does_not_emit_credentials_or_partial_rows(self):
        import evidence
        for mode in ("expired", "unreachable", "oversized", "mismatch", "redirect"):
            with self.subTest(mode=mode), patch.dict(os.environ, {"PD_SECRET_ARN": "dedicated"}), patch("boto3.client") as client, patch("evidence.build_opener") as opener:
                secret = {"access_token": "dummy", "expires_at": int(time.time()) + (0 if mode == "expired" else 3600)}
                client.return_value.get_secret_value.return_value = {"SecretString": json.dumps(secret)}
                if mode == "unreachable":
                    opener.return_value.open.side_effect = OSError("sensitive upstream detail")
                if mode == "oversized":
                    opener.return_value.open.return_value = io.BytesIO(b"a" * (256 * 1024 + 1))
                if mode == "mismatch":
                    opener.return_value.open.return_value = io.BytesIO(encoded({"incident": {"id": "P2", "status": "resolved"}}))
                if mode == "redirect":
                    from urllib.error import HTTPError
                    opener.return_value.open.side_effect = HTTPError("https://elsewhere", 302, "sensitive upstream detail", {}, io.BytesIO())
                with self.assertRaises(evidence.EvidenceError) as err:
                    evidence._incident("P1", "us-east-1")
                self.assertNotIn("sensitive", str(err.exception))
                self.assertNotIn("dummy", str(err.exception))
                if mode == "expired":
                    opener.assert_not_called()
                elif mode == "redirect":
                    self.assertIsNone(opener.call_args.args[0].redirect_request(None, None, 302, "", {}, "https://elsewhere"))

    def test_unavailable_supplement_is_a_gap_but_throttling_retries_whole_job(self):
        from urllib.error import HTTPError
        import evidence
        for code in (403, 404, 429, 503):
            with self.subTest(code=code), patch.dict(os.environ, {"PD_SECRET_ARN": "dedicated"}), patch("boto3.client") as client, patch("evidence.build_opener") as opener:
                client.return_value.get_secret_value.return_value = {"SecretString": json.dumps({"access_token": "dummy", "expires_at": int(time.time()) + 3600})}
                opener.return_value.open.side_effect = [
                    io.BytesIO(encoded({"incident": {"id": "P1", "status": "resolved"}})),
                    HTTPError("https://api.pagerduty.com", code, "sensitive diagnostic", {}, io.BytesIO()),
                    io.BytesIO(encoded({"alerts": [], "more": False})),
                    io.BytesIO(encoded({"log_entries": [], "more": False}))]
                if code in (403, 404):
                    rows = evidence._incident("P1", "us-east-1")
                    self.assertIn("Gap", rows[1]["text"])
                    self.assertNotIn("sensitive", str(rows))
                else:
                    with self.assertRaisesRegex(evidence.EvidenceError, "pagerduty_read_failed"):
                        evidence._incident("P1", "us-east-1")

    def test_untrusted_unicode_is_never_an_invalid_lookup(self):
        import evidence
        self.assertIsNone(evidence._mention("OOMKİlled"))
