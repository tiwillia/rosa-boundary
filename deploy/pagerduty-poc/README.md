# Mock PagerDuty → Boundary workspace PoC

Use only with a personal ephemeral Boundary stack. This Terraform root has
separate local state and creates a narrow rule on the default EventBridge bus,
an SQS queue and DLQ, and two Lambdas. It reads the existing regional audit
bucket and creates one synthetic investigation access point in the existing EFS
filesystem; it does not modify the Boundary stack, contact PagerDuty or OCM, or
start a task.

## Payload and routing

- The EventBridge detail follows the [PagerDuty partner webhook example](https://docs.pagerduty.com/integrations/amazon-eventbridge-integration-guide#faq):
  `detail.event`, `detail.incident.id`, and `detail.incident.service.id`.
  `PutEvents` uses `dev.pagerduty.mock` on the default bus, not an `aws.partner/`
  source. AWS supplies the outer delivery region. The mock source is not proof
  of origin: anyone with `PutEvents` access to this bus can publish it.
- The mock enrichment response mirrors CAD's
  [HTTP mock](https://github.com/openshift/configuration-anomaly-detection/blob/e6450a6f18f1/pkg/pagerduty/pagerduty_test.go#L407-L419)
  and [alert fixture](https://github.com/openshift/configuration-anomaly-detection/blob/e6450a6f18f1/pkg/pagerduty/testdata/alert.json):
  `alerts[].body.details.cluster_id`, with `more: false` for a complete response.
  CORA is downstream of CAD and is not in the PoC path.
- Only the configured synthetic cluster maps to a destination. Both the
  delivery region and `alerts[].body.details.region` are ignored for routing.
  The intake uses the configured AWS region and function ARN and checks the
  synchronous Lambda result. Processing failures retry up to three receives.
- The creator has no function URL, no ECS permissions and no authority to
  change S3 close records. IAM authorizes invocation. `pd-<incident-id>` is
  the workspace ID. The access point records `username=pagerduty` as provenance
  and no OIDC subject; this is not an SRE identity or session grant. The normal
  workspace code checks durable close state and existing workspace tags and
  uses a deterministic EFS client token for concurrent creation. These checks
  are not an atomic lock between S3 close and EFS create.

## Reproduce

From the repository root, run `make test-lambda-pagerduty` and
`make -C deploy/regional build-lambda`. From this directory, run `terraform init`
and `terraform validate`. Reuse the existing dev filesystem and audit bucket
only after verifying the AWS caller, the resource owners, and their region.

Create `.terraform/poc.tfvars.json` (example values only):

```json
{
  "account_id": "000000000000",
  "region": "us-east-2",
  "efs_id": "fs-00000000000000000",
  "audit_bucket": "example-ephemeral-boundary-audit",
  "prefix": "eph-example-pd-poc",
  "service_id": "PSERVICE",
  "cluster_id": "0123456789abcdef0123456789abcdef",
  "mock_alerts": {
    "PINCIDENT": {
      "alerts": [
        {
          "id": "PALERT1",
          "body": {"details": {"cluster_id": "0123456789abcdef0123456789abcdef", "region": "us-west-2"}}
        }
      ],
      "more": false
    }
  }
}
```

Run `terraform plan -var-file=.terraform/poc.tfvars.json -out=.terraform/poc.plan`.
Review that only the overlay resources are created, then run
`terraform apply .terraform/poc.plan`.
Set `REGION` to the dev region, `EFS_ID` to the dev filesystem, and `CLUSTER_ID`
to the synthetic cluster. Use the configured service and incident IDs:

```bash
entries=$(jq -nc '[{
  EventBusName: "default", Source: "dev.pagerduty.mock", DetailType: "PagerDuty Webhook",
  Detail: ({event: "incident.trigger", incident: {id: "PINCIDENT", service: {id: "PSERVICE"}}} | tojson)
}]')
aws events put-events --region "$REGION" --entries "$entries" --output json |
  jq -e 'select(.FailedEntryCount == 0) | .Entries[].EventId'

aws logs filter-log-events --region "$REGION" --log-group-name "$(terraform output -raw intake_log_group)" \
  --filter-pattern '"intake_complete"' --query 'events[].message'
aws efs describe-access-points --region "$REGION" --file-system-id "$EFS_ID" --output json |
  jq --arg path "/$CLUSTER_ID/pd-PINCIDENT" '.AccessPoints[] | select(.RootDirectory.Path == $path)'
```

Wait for the `intake_complete` log and an `available` access point in the
expected region. Repeat `PutEvents` and confirm both successful deliveries
report the same access point. Verify there is no ECS task for the investigation.
Save the event and access-point IDs, disable intake or destroy the overlay
before removing the verified synthetic access point, and leave the existing
Boundary stack and S3 audit data alone.

This proves mock delivery and regional workspace creation, not a live PagerDuty
partner subscription, REST credentials or pagination, two-region deployment,
or subsequent SRE session access. Before production use, agree on responder
ownership and lifecycle, real PagerDuty credential scope, routing across
regions, and retry/DLQ monitoring.
