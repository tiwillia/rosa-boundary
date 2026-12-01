"""Enrich mock PagerDuty webhooks and invoke the selected Boundary region."""

import json
import logging
import os
import re

import boto3
from botocore.config import Config

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


def dispatch(event, source, service, fetch_alerts, routes):
    if (event["source"] != source or event["detail-type"] != "PagerDuty Webhook"
            or event["detail"]["event"] != "incident.trigger"):
        raise ValueError("Unexpected PagerDuty event type")
    incident = event["detail"]["incident"]
    if incident["service"]["id"] != service:
        raise ValueError("PagerDuty service is not enabled")
    incident_id = incident["id"]
    if not isinstance(incident_id, str) or not re.fullmatch(r"[A-Z0-9]{1,32}", incident_id):
        raise ValueError("Invalid PagerDuty incident ID")

    page = fetch_alerts(incident_id)
    if page["more"]:
        raise ValueError("Incomplete incident alert inventory")
    clusters = {
        alert["body"]["details"]["cluster_id"]
        for alert in page["alerts"]
    }
    if len(clusters) != 1:
        raise ValueError("Incident must resolve to exactly one cluster")
    cluster_id = clusters.pop()
    if cluster_id not in routes:
        raise ValueError("No Boundary destination for incident cluster")
    region, function_arn = routes[cluster_id]
    client = boto3.client("lambda", region_name=region, config=Config(
        connect_timeout=3, read_timeout=18, retries={"total_max_attempts": 1}
    ))
    result = client.invoke(
        FunctionName=function_arn, InvocationType="RequestResponse",
        Payload=json.dumps({"cluster_id": cluster_id, "incident_id": incident_id}).encode(),
    )
    with result["Payload"] as stream:
        if result["StatusCode"] != 200 or "FunctionError" in result:
            raise RuntimeError("Regional workspace invocation failed")
        output = json.load(stream)
    if (output.get("region") != region
            or output.get("investigation_id") != f"pd-{incident_id}"
            or not re.fullmatch(r"fsap-[0-9a-f]+", output.get("access_point_id", ""))):
        raise RuntimeError("Regional workspace response did not confirm creation")
    logger.info("intake_complete investigation=%s region=%s access_point=%s",
                output["investigation_id"], region, output["access_point_id"])
    return output


def lambda_handler(event, context):
    fixtures = json.loads(os.environ["MOCK_PAGERDUTY_ALERTS"])
    record, = event["Records"]  # The intake mapping uses a batch size of one.
    return dispatch(json.loads(record["body"]), os.environ["MOCK_PAGERDUTY_SOURCE"],
                    os.environ["PAGERDUTY_SERVICE_ID"], fixtures.__getitem__,
                    json.loads(os.environ["BOUNDARY_ROUTES"]))
