"""AgentCore HTTP entrypoint. No AWS clients or credentials at import time."""

import json
import os
import logging
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

import analysis
import completion

PREFIX = "_boundary-analysis/"
MAX_CHECKPOINT = 1024 * 1024


class Deferred(Exception):
    """The required external KB is not configured."""


def invoke(job):
    client = None
    if not completion.report_only():
        from kb import KB, Unconfigured

        try:
            client = KB.from_env()
        except Unconfigured:
            raise Deferred() from None
        if client is None:
            raise Deferred()

    import evidence
    import jobs

    config = Config(connect_timeout=3, read_timeout=90, retries={"total_max_attempts": 1})
    return process(job, s3=boto3.client("s3", config=config), bucket=os.environ["AUDIT_BUCKET"],
                   kb=client, verify=jobs.verify, collect=evidence.collect,
                   model_factory=lambda: boto3.client("bedrock-runtime", config=config))


def load(s3, bucket, key):
    if not completion.object_exists(s3, bucket, key):
        return None
    response = s3.get_object(Bucket=bucket, Key=key)
    with closing(response["Body"]) as stream:
        data = stream.read(MAX_CHECKPOINT + 1)
    if len(data) > MAX_CHECKPOINT:
        raise ValueError("oversized checkpoint")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("invalid checkpoint")
    return value


def choose(s3, bucket, key, value):
    """First durable draft wins. Never proceed with a losing local draft."""
    body = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    if len(body) > MAX_CHECKPOINT:
        raise ValueError("oversized checkpoint")
    try:
        s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType="application/json", IfNoneMatch="*")
    except ClientError as error:
        if error.response["Error"]["Code"] not in ("412", "PreconditionFailed"):
            raise  # Including 409 ConditionalRequestConflict: retry the invocation.
        winner = load(s3, bucket, key)
        if winner is None:
            raise RuntimeError("checkpoint unavailable")
        return winner
    return value


def identity(job):
    return {"analysisId": job["analysisId"], "investigationId": job["investigationId"],
            "pagerDutyRef": "https://api.pagerduty.com/incidents/" + job["incidentId"]}


def report(job, proposal):
    draft, refs = proposal["draft"], proposal["refs"]
    return analysis.contract("Analysis", {
        **identity(job), **analysis.resolve({k: draft[k] for k in ("summary", "citations")}, refs),
        "conclusion": "no_confirmed_match", "entries": [analysis.resolve(e, refs) for e in draft["entries"]]})


def record(job, kb, proposal):
    analysis.validate(proposal, report_only=False)
    result = report(job, proposal)
    decision = proposal["draft"]["decision"]
    refs = proposal["refs"]
    aid = job["analysisId"]
    if decision["kind"] != "no_confirmed_match":
        if decision["kind"] == "reuse":
            revision = proposal["candidates"][decision["candidate"] - 1]
        else:
            solution = analysis.resolve(decision["solution"], refs)
            # Links are never supplied by the model. The incident reference is application-owned.
            solution["referenceLinks"] = [result["pagerDutyRef"]]
            publication = analysis.contract("Publish", {"solution": solution, "reason": decision["rationale"]})
            receipt = kb.publish(publication["solution"], publication["reason"], "publish-" + aid)
            revision = {"solutionId": receipt["id"], "revision": receipt["revision"]}
        result.update(conclusion="confirmed", match=analysis.resolve({**revision, "rationale": decision["rationale"],
                                                                     "citations": decision["citations"]}, refs))
    analysis.contract("Analysis", result)
    receipt = kb.record(job["incidentId"], result, "record-" + aid)
    analysis.contract("RecordedAnalysis", receipt)
    if any(receipt[k] != job[k] for k in ("analysisId", "incidentId", "investigationId")):
        raise ValueError("mismatched record receipt")


def process(job, *, s3, bucket, kb, verify, collect, model_factory):
    receipt = verify(job, s3, bucket)
    if not isinstance(receipt, dict):
        raise ValueError("invalid receipt")
    aid = analysis.contract("Id", job["analysisId"])
    report_only = kb is None
    success = {"analysisId": aid, "status": "reported" if report_only else "recorded"}
    if not report_only and kb.exists(job["incidentId"], aid):
        return success
    folder = "reports" if report_only else "checkpoints"
    key = f"{PREFIX}{folder}/{aid}.json"
    stored = load(s3, bucket, key)
    if stored is None:
        rows = collect(job, receipt)
        proposal = analysis.propose(rows, kb, model_factory())
        value = report(job, proposal) if report_only else {"identity": identity(job), "proposal": proposal}
        stored = choose(s3, bucket, key, value)
    if report_only:
        analysis.contract("Analysis", stored)
        if stored["conclusion"] != "no_confirmed_match" or any(stored[k] != v for k, v in identity(job).items()):
            raise ValueError("mismatched report")
    else:
        if stored["identity"] != identity(job):
            raise ValueError("mismatched checkpoint")
        record(job, kb, stored["proposal"])
    return success


class RuntimeServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        # socketserver's default traceback may contain request or downstream data.
        logging.warning("http_transport_failure")


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, fmt, *args):
        # Don't log caller-controlled paths, headers or request lines.
        pass

    def reply(self, status, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_error(self, code, message=None, explain=None):
        self.reply(code, {"error": "invalid_request"})

    def do_GET(self):
        if self.path != "/ping":
            return self.send_error(404)
        self.reply(200, {"status": "Healthy", "time_of_last_update": int(time.time())})

    def do_POST(self):
        if self.path != "/invocations":
            return self.send_error(404)
        if self.headers.get_content_type() != "application/json":
            return self.send_error(415)
        try:
            sizes = self.headers.get_all("Content-Length", [])
            if self.headers.get("Transfer-Encoding") or len(sizes) != 1 or not sizes[0].isascii() or not sizes[0].isdigit():
                return self.send_error(400)
            size = int(sizes[0])
            if size > 16 * 1024:
                return self.send_error(413)
            def unique(pairs):
                result = dict(pairs)
                if len(pairs) != len(result):
                    raise ValueError
                return result
            raw = self.rfile.read(size)
            if len(raw) != size:
                return self.send_error(400)
            job = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
            if not isinstance(job, dict):
                return self.send_error(400)
        except (ValueError, RecursionError, OSError):
            return self.send_error(400)
        try:
            result = invoke(job)
        except Deferred:
            logging.warning("kb_unconfigured")
            return self.reply(503, {"error": "kb_unconfigured"})
        except Exception:
            logging.warning("analysis_failed")
            return self.reply(503, {"error": "analysis_failed"})
        self.reply(200, result)


if __name__ == "__main__":
    with RuntimeServer(("0.0.0.0", 8080), Handler) as httpd:
        httpd.serve_forever()
