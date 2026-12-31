# OpsForge Security Model

## Identity, Tenancy, and Authorization (API)
- `OPSFORGE_AUTH_MODE=session` (default) uses server-issued, HttpOnly, SameSite=Lax
  session cookies. First-run setup (`POST /api/auth/bootstrap`) is only possible
  while no organization exists; set `OPSFORGE_ALLOW_BOOTSTRAP=0` afterwards.
- `OPSFORGE_AUTH_MODE=oidc` verifies bearer access tokens against
  `OPSFORGE_OIDC_USERINFO_URL` and requires an existing organization membership.
- `OPSFORGE_AUTH_MODE=dev` is an explicit local-only bypass. Never enable it in
  a shared deployment.
- Roles are derived from organization membership (`viewer`, `operator`,
  `approver`, `admin`, `owner`) and checked on every route. Client-supplied
  roles (`X-OpsForge-Role`) and browser-stored role selectors are ignored.
- Mission, approval, project, audit, and event reads/writes are scoped by the
  caller's `org_id`. Cross-tenant mission ids return 404/409 without disclosure.
- Cookie-authenticated unsafe requests validate the `Origin` header against
  `OPSFORGE_ALLOWED_ORIGINS`.
- Launch and approval decisions accept `Idempotency-Key`; replays with the same
  payload return the stored response, while payload reuse conflicts with 409.
- Passwords are stored as per-user scrypt hashes. Session tokens are stored only
  as SHA-256 hashes and can be revoked. Login failures are throttled.
- Set `OPSFORGE_COOKIE_SECURE=1` (or terminate TLS and forward
  `X-Forwarded-Proto: https`) in production.

## Threat Model — STRIDE

### Spoofing
- Streamlit operator access is protected by `OPSFORGE_ACCESS_CODE` when configured.
- Hosted-provider credentials remain environment/configuration secrets and are never rendered as values.
- Approval decisions are one-time and recorded with actor, timestamp, and hash-chain evidence.

### Tampering
- Mission state is persisted atomically.
- Patches are scoped to allowed repository-relative paths and applied only in isolated worktrees.
- The audit log is append-only SHA-256 JSONL: deletion, insertion, reorder, and field mutation are detectable.

### Repudiation
- Approval create/approve/reject events are recorded in the audit chain.
- Audit records contain sequence, UTC timestamp, actor, event, details, previous hash, and record hash.

### Information Disclosure
- Secret-bearing environment variables are stripped or allowlisted for subprocess execution.
- Client, artifact, voice, and document paths use existing redaction and prompt-injection neutralization.
- Audit UI exposes hashes, timestamps, and event metadata rather than raw credentials.

### Denial of Service
- Hosted calls enforce mission and daily INR budgets.
- Controlled commands have timeout, output-size, CPU, memory, and filesystem controls where sandboxed.
- Trace and output rendering remain bounded in operator workflows.

### Elevation of Privilege
- Mutations require policy and autonomy checks; L3 operations require approval.
- Host tools fail closed unless explicitly allowlisted.
- Host tool execution requires `OPSFORGE_ALLOW_HOST_TOOLS=1`.
- Docker execution uses read-only mounts, dropped capabilities, no-new-privileges, no network, CPU/memory limits, and temporary tmpfs limits.

## Supported Security Controls
- Explicit access code gate (`OPSFORGE_ACCESS_CODE`)
- Deterministic policy/kernel gates
- Scoped worktrees and patch path enforcement
- Approval queue and one-decision enforcement
- Hash-chain audit verification
- Controlled command runner
- External scanner control
- Secret environment allowlists
- Supply-chain workflow and Dependabot
- Live and offline test suites

## Reporting
Do not open a public issue for suspected secrets or active compromise. Share the minimum reproduction details through a private maintainer channel and rotate affected credentials immediately.
