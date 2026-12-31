# GitHub Actions failure intake

OpsForge can accept completed GitHub Actions workflow failures as tenant-scoped
missions. The webhook only queues the incident; repository loading, workflow
log retrieval, deterministic scanning, RCA, release-gate evaluation and any
policy-controlled remediation proposal happen in the supervised worker.

## 1. Register the repository

1. Sign in to the OpsForge organization that owns the repository.
2. Open **Projects** and create or update the project.
3. Enter the canonical GitHub repository as `owner/repository` (or its HTTPS
   GitHub repository URL).
4. Save the project.

A GitHub repository can be bound to only one OpsForge project across all
organizations. This prevents an inbound repository event from being routed to
multiple tenants. Updating a project's name or repository scope without
resubmitting the GitHub repository preserves the existing binding.

## 2. Configure the OpsForge server

Set these environment variables on the API and worker processes:

| Variable | Required | Purpose |
| --- | --- | --- |
| `OPSFORGE_GITHUB_WEBHOOK_SECRET` | Yes | Shared secret used to verify GitHub's `X-Hub-Signature-256` HMAC. Use a long random value. |
| `OPSFORGE_GITHUB_TOKEN` | For private repositories / log access | Fine-grained GitHub token for repository source and Actions log read access. |
| `OPSFORGE_CI_MAX_INR` | No | Hosted inference spend ceiling for each CI failure mission; defaults to `5.0`. |
| `OPSFORGE_DB` | Yes in multi-process deployment | Shared SQLite database path for the API, worker, project registry, delivery ledger and mission queue. |

For a fine-grained token, grant access only to the connected repository and
the minimum permissions needed: **Contents: read** for the exact commit
snapshot and **Actions: read** for workflow-run logs. Do not grant write
permissions for this intake integration. Store the token as a server secret;
never put it in a browser variable or webhook URL.

Without a token, public repository snapshots can be downloaded through
GitHub's public archive endpoint. Private repository downloads will fail
closed. If the workflow log archive is unavailable or the token cannot read
Actions logs, the mission still retains the signed workflow metadata and
records that its log archive was unavailable.

## 3. Configure the GitHub webhook

In the GitHub repository:

1. Open **Settings → Webhooks → Add webhook**.
2. Set the payload URL to `https://<your-opsforge-host>/api/webhooks/github`.
3. Choose `application/json` as the content type.
4. Set the webhook secret to the same value as
   `OPSFORGE_GITHUB_WEBHOOK_SECRET`.
5. Subscribe only to **Workflow runs** (`workflow_run`).
6. Save the webhook and verify its delivery status.

OpsForge accepts only `workflow_run` events whose action and run status are
both `completed`, with a failure conclusion (`failure`, `timed_out`,
`startup_failure`, or `action_required`). Other events, successful runs,
and non-completed runs are acknowledged but ignored. GitHub delivery IDs are
persisted and deduplicated across API processes.

## 4. What happens after intake

1. OpsForge verifies the HMAC before parsing the payload and applies a 1 MB
   webhook-body limit.
2. It resolves the repository to exactly one registered tenant project.
   Unregistered repositories are acknowledged but do not create a mission.
3. It creates a deterministic mission ID from the GitHub delivery ID and
   enqueues one tenant-scoped job.
4. The worker downloads a bounded text snapshot at the exact failing commit
   SHA and retrieves the run's compressed logs when permitted.
5. Logs are bounded, redacted and wrapped as untrusted diagnostic data before
   they reach the Debugger. Repository file paths and archive sizes are also
   constrained by the repository loader.
6. The incident supervisor routes the mission through Debugger RCA, Auditor
   deterministic scans and the release gate. Any Remediator proposal still
   passes the existing scope, policy, budget and human-approval checks.

## 5. Safety and current execution boundary

- GitHub event fields, commit metadata and workflow logs are untrusted input.
  They are never interpreted as shell commands or trusted instructions.
- The webhook token is read-only. The intake endpoint does not push commits,
  create branches, approve pull requests, trigger deployments or change the
  connected GitHub repository.
- Remediator changes are mission artifacts/diffs subject to the existing
  approval workflow. Publishing an approved remediation as a Git commit or
  GitHub pull request is a separate integration phase and is not performed by
  this webhook path.
- The repository archive is capped at 10 MB, each extracted file at 200 KB,
  and the number of extracted text files at 60. Workflow logs are capped at
  10 MB compressed, 2 MB extracted text and 80,000 characters.
- If the webhook secret is not configured, the endpoint returns HTTP 503.
  Invalid HMAC signatures return HTTP 401. A misconfigured or unavailable
  private repository token is reported as a failed mission with a redacted
  diagnostic reason.

GitHub Actions intake currently requires `OPSFORGE_DB_BACKEND=sqlite` so
the authentication store, project registry, queue, delivery ledger, and
SQLAlchemy durable mission tables share one SQLite database. The endpoint
returns HTTP 503 when PostgreSQL is configured; enabling it there requires a
PostgreSQL-native identity adapter and project-registry bridge first.

The API and worker must use the same `OPSFORGE_DB` path. Keep the shared
database and its backup under the same operational controls as the other
OpsForge tenant data.
