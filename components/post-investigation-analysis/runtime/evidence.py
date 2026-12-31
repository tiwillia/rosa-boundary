"""Read-only evidence projection. Nothing here interprets source text as instructions."""
from contextlib import closing
import json
import os
import re
import time
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

import boto3

import jobs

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


def _notes(client, bucket, prefix, entry, version):
    uri = f"s3://{bucket}/{prefix}"
    key = prefix + "workspace/" + entry["key"]
    length = entry["length"]
    if length > _NOTE_BYTES:
        return [_row(uri + "source-manifest.json", "entries", "Gap: verified responder notes exceed the read limit.")]
    try:
        obj = client.get_object(Bucket=bucket, Key=key, VersionId=version)
        with closing(obj["Body"]) as body:
            raw = body.read(length + 1)
    except Exception:
        raise EvidenceError("s3_read_failed") from None
    if obj.get("VersionId") != version or len(raw) != length or jobs.digest(raw) != entry["sha256"]:
        raise EvidenceError("evidence_provenance_mismatch")
    locator = f"s3://{bucket}/{key}"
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


def collect(job, manifest, s3, bucket):
    """Read only named, version-pinned files from jobs.verify, never event paths."""
    prefix, files = manifest
    workspace = []
    for entry, version in files:
        if entry["key"] in _NOTES:
            workspace.extend(_notes(s3, bucket, prefix, entry, version))
    if not workspace:
        workspace.append(_row(f"s3://{bucket}/{prefix}source-manifest.json", "entries",
                              "Gap: no approved responder notes in verified workspace."))
    incident = _incident(job["incidentId"], job["region"])
    # No authenticated task-to-shell mapping is published by the current
    # finalizer. Do not use request event fields, time proximity or container
    # streams, and do not query CloudTrail or Bedrock invocation payloads.
    gap = _row(f"cloudwatch:/ecs/{job['deployment']}/ssm-sessions", "coverage",
               "Gap: no authoritative task-to-shell mapping; ECS Exec transcripts not read.")
    return incident + workspace + [gap]
