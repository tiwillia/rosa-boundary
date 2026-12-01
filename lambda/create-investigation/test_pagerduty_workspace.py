import importlib
import json
from unittest.mock import patch

import pytest

CLUSTER = "0" * 32
EVENT = {"cluster_id": CLUSTER, "incident_id": "PINCIDENT"}


@pytest.fixture
def workspace(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-2")
    monkeypatch.setenv("AWS_REGION", "us-east-2")
    monkeypatch.setenv("PAGERDUTY_CLUSTERS", json.dumps([CLUSTER]))
    with patch("boto3.client"):
        return importlib.import_module("pagerduty_workspace")


def test_workspace_uses_no_user_or_task(workspace):
    with patch.object(workspace.handler, "create_investigation_task",
                      return_value={"accessPointId": "fsap-abc123"}) as create:
        assert workspace.lambda_handler(EVENT, None) == {
            "region": "us-east-2", "investigation_id": "pd-PINCIDENT", "access_point_id": "fsap-abc123",
        }
        assert create.call_args.kwargs["oidc_sub"] == ""
        assert create.call_args.kwargs["username"] == "pagerduty"
        assert create.call_args.kwargs["skip_task"] is True
        assert create.call_args.kwargs["investigation_id"] == "pd-PINCIDENT"


@pytest.mark.parametrize("event", [
    {**EVENT, "username": "someone"},
    {**EVENT, "cluster_id": "other"},
    {**EVENT, "incident_id": "../unsafe"},
])
def test_workspace_rejects_unapproved_inputs(workspace, event):
    with patch.object(workspace.handler, "create_investigation_task") as create, pytest.raises(ValueError):
        workspace.lambda_handler(event, None)
    create.assert_not_called()
