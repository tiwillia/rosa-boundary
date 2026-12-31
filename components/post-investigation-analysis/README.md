# Post-investigation analysis

After Boundary closes a PagerDuty investigation, this component writes a JSON report to `_boundary-analysis/reports/<analysisId>.json` in the regional audit bucket. The report summarizes findings, cites the evidence and identifies gaps. It does not change the incident, take corrective action or publish to a knowledge base.

## Architecture

```mermaid
flowchart LR
    Scheduler[EventBridge Scheduler] --> Discovery[Discovery Lambda] --> SQS --> Worker[Worker Lambda] --> AgentCore
    Close[S3 close records] --> Discovery
    Close --> AgentCore
    Notes[S3 workspace snapshot] -->|Optional notes| AgentCore
    PagerDuty --> AgentCore
    AgentCore <-->|Excerpts and findings| Bedrock[Bedrock model]
    AgentCore --> Report[S3 report]
```

The two Lambda functions find work and deliver it. Bedrock AgentCore hosts the analysis code. This keeps model calls off the investigation close path and lets the two Lambda functions run without permission to read workspace files, retrieve the PagerDuty token or invoke the model.

| Step | Responsibility |
| --- | --- |
| [Discovery Lambda](lambda/discovery.py) | When enabled, EventBridge Scheduler starts a sweep every five minutes. Discovery checks a page of close records and queues eligible investigations without a report. A `pd-` name alone is not proof that PagerDuty created the investigation. |
| SQS and [worker Lambda](lambda/worker.py) | SQS lets each investigation retry independently. The worker takes one message, checks for an existing report and otherwise invokes the pinned AgentCore endpoint. If the runtime does not confirm the expected analysis ID and `reported` status, the worker fails the message for retry. Repeated failures go to a dead-letter queue. |
| [AgentCore runtime](runtime/server.py) | Rechecks the job against the protected close records, [collects evidence](runtime/evidence.py), [asks the Bedrock model for cited findings](runtime/analysis.py) and writes the validated report to S3. |

Both Lambdas use the same ZIP. Only AgentCore runs the ARM64 container image. Both packages include [shared/jobs.py](shared/jobs.py) so they agree on job identity and what counts as a complete report. Retries reuse a valid report. Concurrent runs can both call the model, but a conditional S3 write prevents one from overwriting the other's report.

## Which audit artifacts does the agent review?

**The agent verifies the investigation close, but does not yet review the full audit trail.** Verification establishes which files Boundary preserved, not what the responder did.

| Source | Current use |
| --- | --- |
| S3 close records | Validate the close request, status, receipt, verification record and manifest. These identify the investigation and the exact S3 versions of the files copied at close. |
| [Workspace snapshot at close](../../lambda/reap-investigations/close_finalization.py) | Read only `notes.txt` and `workspace/notes.txt` relative to the workspace root. Boundary does **not** create either file. If neither exists, the report flags a gap. |
| [Task-exit snapshots and CloudWatch session logs](../../docs/runbooks/audit-log-access.md) | Not read. This includes task transfer reports, shell history and ECS Exec transcripts. The close records do not reliably link shell sessions to the investigation. |
| PagerDuty | Read incident status and selected terms and event types from the incident, notes, alerts and timeline. This is incident context, not a record of shell activity. |

The model receives numbered excerpts and coverage gaps, not raw files. The runtime maps citations back to their sources. A mention of `rollout undo`, for example, does not prove anyone ran it or that it restored service.

## Local development

Run from this directory:

- `make test` runs the offline Python 3.14 tests with `uv` and mocked service calls.
- `make agentcore-image` builds the Linux ARM64 runtime image locally with Podman. It does not publish the image or package the Lambdas.

The component is off by default. See the [regional deployment guide](../../deploy/regional/README.md#post-investigation-analysis-opt-in) for manual invocation, scheduled processing and rollback.
