"""Private, IAM-invoked workspace creation for the PagerDuty PoC."""

import json
import logging
import os
import re

import boto3

import handler

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


def lambda_handler(event, context):
    # No caller-supplied actor, filesystem, task parameters, or AWS region.
    cluster_id = event["cluster_id"]
    incident_id = event["incident_id"]
    if set(event) != {"cluster_id", "incident_id"}:
        raise ValueError("Unexpected workspace request fields")
    if cluster_id not in json.loads(os.environ["PAGERDUTY_CLUSTERS"]):
        raise ValueError("Cluster not enabled in this Boundary region")
    if not isinstance(incident_id, str) or not re.fullmatch(r"[A-Z0-9]{1,32}", incident_id):
        raise ValueError("Invalid PagerDuty incident ID")
    investigation_id = f"pd-{incident_id}"
    handler.validate_identifier(cluster_id, "cluster_id")

    # IAM authenticates the intake. There is no human owner or OIDC subject;
    # these legacy AP tags are provenance, not the SRE session's ABAC identity.
    result = handler.create_investigation_task(
        cluster=None, task_def=None, oidc_sub="",
        username="pagerduty", abac_tag_key=None, abac_tag_value=None,
        investigation_id=investigation_id, cluster_id=cluster_id,
        subnets=[], security_group=None, efs_filesystem_id=handler.EFS_FILESYSTEM_ID,
        skip_task=True,
    )
    access_point = result["accessPointId"]
    region = os.environ["AWS_REGION"]
    logger.info("workspace_ready region=%s investigation=%s access_point=%s",
                region, investigation_id, access_point)
    return {"region": region, "investigation_id": investigation_id, "access_point_id": access_point}
