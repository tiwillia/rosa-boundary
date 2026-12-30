"""Read-only evidence projection. Nothing here interprets source text as instructions."""
from contextlib import closing
import hashlib
import json
import os
import re
import time
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

import boto3


class EvidenceError(RuntimeError):
    """Safe, low-cardinality failure category suitable for retry reporting."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


# Positive vocabulary rather than a blacklist of secret formats. Unknown strings,
# shell arguments, raw payloads, control characters and identifiers never pass.
# A mention is not proof of an action, attribution, outcome or causality.
_TERMS = ("OOMKilled", "CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull",
          "FailedScheduling", "NodeNotReady", "DiskPressure", "MemoryPressure",
          "KubePodCrashLooping", "KubeNodeNotReady", "Pending", "Degraded",
          "connection refused", "connection timed out", "context deadline exceeded",
          "certificate has expired", "no space left on device", "permission denied",
          "rollout restart", "rollout undo", "oc adm drain", "oc adm uncordon")
_MENTION = re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, _TERMS)) + r")(?![\w-])", re.I | re.ASCII)
_CANONICAL = {v.lower(): v for v in _TERMS}


def _row(locator, position, text):
    return {"locator": locator, "position": position, "text": text}


def _mention(value):
    if not isinstance(value, str):
        return None
    terms = {_CANONICAL[m[0].lower()] for m in _MENTION.finditer(value[:4096])}
    if terms:
        return "Source mentions (context and outcome unverified): " + ", ".join(sorted(terms))
    return None


def _page(opener, url, token):
    request = Request(url, headers={"Authorization": "Bearer " + token,
                                    "Accept": "application/vnd.pagerduty+json;version=2"})
    try:
        with opener.open(request, timeout=5) as response:
            body = response.read(256 * 1024 + 1)
    except HTTPError as error:
        error.close()
        raise
    if len(body) > 256 * 1024:
        raise EvidenceError("pagerduty_response_too_large")
    return json.loads(body)


def _incident(incident, region):
    if not re.fullmatch(r"[A-Z0-9]{1,61}", incident):
        raise EvidenceError("invalid_incident_id")
    try:
        secret = boto3.client("secretsmanager", region_name=region).get_secret_value(
            SecretId=os.environ["PD_SECRET_ARN"])
        credential = json.loads(secret["SecretString"])
        token, expiry = credential["access_token"], credential["expires_at"]
        if (not re.fullmatch(r"[A-Za-z0-9._~+/-]{1,4096}={0,2}", token)
                or type(expiry) is not int or not 60 < expiry - time.time() <= 86400):
            raise ValueError
    except Exception:
        raise EvidenceError("pagerduty_credential_unavailable") from None

    base = "https://api.pagerduty.com/incidents/" + incident
    opener = build_opener(_NoRedirect())
    try:
        doc = _page(opener, base, token)["incident"]
        if doc["id"] != incident or doc["status"] not in ("acknowledged", "triggered", "resolved"):
            raise EvidenceError("invalid_pagerduty_incident")
        rows = [_row(base, "incident.status", "Incident status: " + doc["status"])]
        if text := _mention(doc.get("title")):
            rows.append(_row(base, "incident.title", text))
        for name, field in (("notes", "content"), ("alerts", "summary"), ("log_entries", "type")):
            url = base + "/" + name
            try:
                page = _page(opener, url + ("" if name == "notes" else "?limit=8"), token)
            except HTTPError as error:
                if error.code not in (403, 404):
                    raise
                reason = "access denied" if error.code == 403 else "not found"
                rows.append(_row(url, "coverage", "Gap: supplemental source " + reason + "."))
                continue
            items = page[name]
            if not isinstance(items, list):
                raise EvidenceError("invalid_pagerduty_page")
            for i, item in enumerate(items[:8]):
                value = item.get(field)
                if name == "log_entries":
                    text = value if value in ("acknowledge_log_entry", "resolve_log_entry",
                                              "trigger_log_entry", "escalate_log_entry") else None
                else:
                    text = _mention(value)
                if text:
                    item_id = item.get("id")
                    pos = f"id={item_id}" if isinstance(item_id, str) and re.fullmatch(r"[A-Z0-9]{1,61}", item_id) else f"index={i}"
                    rows.append(_row(url, pos + "." + field, text))
            if len(items) > 8 or page.get("more") is True:
                rows.append(_row(url, "coverage", "Gap: only the first eight items were considered."))
    except EvidenceError:
        raise
    except Exception:
        raise EvidenceError("pagerduty_read_failed") from None
    return rows


# Produced by the close finalizer. Unlike task escrow, these keys are in a
# service-only attempt namespace. Explicit names from the close-finalization
# fixture and audit access runbook; never list or follow arbitrary entries.
_NOTES = ("notes.txt", "workspace/notes.txt")
_NOTE_BYTES = 64 << 10
_PROOF_BYTES = 8 << 20
_UUID = r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"


def _require(condition):
    if not condition:
        raise EvidenceError("evidence_provenance_mismatch")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _get(client, bucket, key, limit, version=None):
    try:
        params = {"VersionId": version} if version is not None else {}
        obj = client.get_object(Bucket=bucket, Key=key, **params)
        with closing(obj["Body"]) as body:
            if version is not None:
                _require(obj.get("VersionId") == version)
            data = body.read(limit + 1)
        if len(data) > limit:
            raise EvidenceError("evidence_size_limit")
        return data
    except EvidenceError:
        raise
    except Exception:
        raise EvidenceError("s3_read_failed") from None


def _workspace(job, receipt, bucket, region):
    ap, attempt = job["accessPoint"], job["attempt"]
    cluster, inv = job["cluster"], job["investigationId"]
    seal, token = receipt["seal"], receipt["request_token"]
    _require(re.fullmatch(r"fsap-[0-9a-f]{8,32}", ap) and
             all(re.fullmatch(_UUID, key) for key in (attempt, seal, token)) and
             all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", key) for key in (cluster, inv)))
    prefix = f"_boundary-close/evidence/{ap}/attempts/{attempt}/"
    uri = f"s3://{bucket}/{prefix}"
    receipt_key = f"_boundary-close/{ap}/{seal}.json"
    scoped = dict(schema_version=2, access_point_id=ap, attempt_id=attempt, request_token=token, seal=seal)
    source_scope = dict(scoped, cluster_id=cluster, investigation_id=inv)
    dest_digest = _sha((uri + "workspace/").encode())
    def matches(record, fields):
        return all(record.get(k) == v for k, v in fields.items())
    _require(job["receiptKey"] == receipt_key and receipt.get("cleanup_complete") is True and
             matches(receipt, dict(source_scope, deployment=job["deployment"], assurance="observed-quiescence",
                                   status="verified", workspace_uri_sha256=dest_digest,
                                   manifest_ref=uri+"source-manifest.json", verification_ref=uri+"verification.json")))
    client = boto3.client("s3", region_name=region)
    status = json.loads(_get(client, bucket, f"_boundary-close/status/{cluster}/{inv}.json", 16 << 10))
    _require(matches(status, dict(kind="close_status", schema_version=1, status="completed", cluster_id=cluster,
                                  investigation_id=inv, receipt_key=receipt_key, access_point_id=ap,
                                  attempt_id=attempt, request_token=token)))
    proof_raw = _get(client, bucket, prefix + "verification.json", _PROOF_BYTES)
    _require(_sha(proof_raw) == status["verification_sha256"])
    proof = json.loads(proof_raw)
    _require(matches(proof, dict(scoped, kind="close_verification", deployment=job["deployment"],
                                 assurance="observed-quiescence", destination_uri_sha256=dest_digest,
                                 manifest_sha256=receipt["manifest_sha256"])))
    manifest_raw = _get(client, bucket, prefix + "source-manifest.json", _PROOF_BYTES)
    _require(_sha(manifest_raw) == proof["source_sha256"])
    manifest = json.loads(manifest_raw)
    _require(matches(manifest, dict(source_scope, kind="close_source_manifest", manifest_sha256=receipt["manifest_sha256"])))
    entries, versions = manifest["entries"], proof["version_ids_in_manifest_order"]
    _require(isinstance(entries, list) and isinstance(versions, list) and
             len(entries) == manifest["file_count"] == len(versions) == receipt["object_versions"] and
             _sha(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()) == receipt["manifest_sha256"])
    rows = []
    for name in _NOTES:
        selected = [(e, v) for e, v in zip(entries, versions) if e["key"] == name]
        _require(len(selected) <= 1)
        if selected:
            entry, version = selected[0]
            rows.extend(_notes(client, bucket, prefix, name, entry, version))
    return rows or [_row(uri + "source-manifest.json", "entries", "Gap: no approved responder notes in verified workspace.")]


def _notes(client, bucket, prefix, name, entry, version):
    uri = f"s3://{bucket}/{prefix}"
    _require(isinstance(version, str) and 0 < len(version) <= 1024 and version.strip().lower() not in ("", "null"))
    length = entry["length"]
    _require(type(length) is int and length >= 0)
    if length > _NOTE_BYTES:
        return [_row(uri + "source-manifest.json", "entries", "Gap: verified responder notes exceed the read limit.")]
    raw = _get(client, bucket, prefix + "workspace/" + name, length, version)
    _require(len(raw) == length and _sha(raw) == entry["sha256"])
    locator = uri + "workspace/" + name
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        lines = []
    rows = []
    for n, line in enumerate(lines, 1):
        if text := _mention(line):
            rows.append(_row(locator, f"sha256:{entry['sha256']}; line {n}", text))
            if len(rows) == 8:
                break
    return rows or [_row(locator, "coverage", "Gap: no approved terms projected from responder notes.")]


def collect(job, receipt):
    """Materialize from jobs.verify's independently corroborated envelope and receipt."""
    try:
        bucket, deployment = os.environ["AUDIT_BUCKET"], os.environ["DEPLOYMENT"]
        region = os.environ.get("AWS_REGION") or os.environ["AWS_DEFAULT_REGION"]
        _require(job["deployment"] == deployment and job["region"] == region and
                 re.fullmatch(r"[A-Z0-9]{1,61}", job["incidentId"]))
        workspace = _workspace(job, receipt, bucket, region)
        incident = _incident(job["incidentId"], region)
    except EvidenceError:
        raise
    except Exception:
        raise EvidenceError("invalid_evidence_bundle") from None
    # No authenticated task-to-shell mapping is published by the current
    # finalizer. Do not use request event fields, time proximity or container
    # streams, and do not query CloudTrail or Bedrock invocation payloads.
    gap = _row(f"cloudwatch:/ecs/{deployment}/ssm-sessions", "coverage",
               "Gap: no authoritative task-to-shell mapping; ECS Exec transcripts not read.")
    return incident + workspace + [gap]
