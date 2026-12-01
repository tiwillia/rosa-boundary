import io
import json
from unittest.mock import Mock, patch

import pytest

import pagerduty_intake

SOURCE = "dev.pagerduty.mock"
SERVICE = "PSERVICE"
CLUSTER = "0" * 32
EVENT = {
    "source": SOURCE,
    "detail-type": "PagerDuty Webhook",
    "region": "us-east-1",
    "detail": {"event": "incident.trigger", "incident": {"id": "PINCIDENT", "service": {"id": SERVICE}}},
}
ALERT = {"id": "PALERT1", "body": {"details": {"cluster_id": CLUSTER, "region": "us-west-2"}}}
ARN = "arn:aws:lambda:us-east-2:000000000000:function:workspace"
ROUTES = {CLUSTER: ["us-east-2", ARN]}
RESPONSE = {"region": "us-east-2", "investigation_id": "pd-PINCIDENT", "access_point_id": "fsap-abc123"}


def test_sqs_event_routes_by_config_not_webhook_or_alert_region(monkeypatch):
    for key, value in {
        "MOCK_PAGERDUTY_ALERTS": json.dumps({"PINCIDENT": {"alerts": [ALERT], "more": False}}),
        "MOCK_PAGERDUTY_SOURCE": SOURCE,
        "PAGERDUTY_SERVICE_ID": SERVICE,
        "BOUNDARY_ROUTES": json.dumps(ROUTES),
    }.items():
        monkeypatch.setenv(key, value)
    with patch.object(pagerduty_intake.boto3, "client") as client:
        invoke = client.return_value.invoke
        invoke.return_value = {"StatusCode": 200, "Payload": io.BytesIO(json.dumps(RESPONSE).encode())}
        assert pagerduty_intake.lambda_handler({"Records": [{"body": json.dumps(EVENT)}]}, None) == RESPONSE
        assert client.call_args.args == ("lambda",)
        assert client.call_args.kwargs["region_name"] == "us-east-2"
        assert invoke.call_args.kwargs["FunctionName"] == ARN
        assert invoke.call_args.kwargs["InvocationType"] == "RequestResponse"
        assert json.loads(invoke.call_args.kwargs["Payload"]) == {"cluster_id": CLUSTER, "incident_id": "PINCIDENT"}


@pytest.mark.parametrize("alerts,more,routes", [
    ([], False, ROUTES),
    ([ALERT], True, ROUTES),
    ([ALERT], False, {}),
    ([ALERT, {"body": {"details": {"cluster_id": "different"}}}], False, ROUTES),
])
def test_missing_or_ambiguous_route_never_invokes(alerts, more, routes):
    with patch.object(pagerduty_intake.boto3, "client") as client, pytest.raises(ValueError):
        pagerduty_intake.dispatch(EVENT, SOURCE, SERVICE, lambda _: {"alerts": alerts, "more": more}, routes)
    client.assert_not_called()


def test_unapproved_service_is_rejected_before_enrichment():
    fetch = Mock()
    with pytest.raises(ValueError, match="service"):
        pagerduty_intake.dispatch(EVENT, SOURCE, "POTHER", fetch, ROUTES)
    fetch.assert_not_called()


@pytest.mark.parametrize("function_error,response", [
    ({"FunctionError": "Unhandled"}, RESPONSE),
    ({}, {**RESPONSE, "region": "us-east-1"}),
])
def test_transport_success_is_not_workspace_success(function_error, response):
    with patch.object(pagerduty_intake.boto3, "client") as client, pytest.raises(RuntimeError):
        client.return_value.invoke.return_value = {
            "StatusCode": 200, "Payload": io.BytesIO(json.dumps(response).encode()), **function_error,
        }
        pagerduty_intake.dispatch(EVENT, SOURCE, SERVICE, lambda _: {"alerts": [ALERT], "more": False}, ROUTES)
