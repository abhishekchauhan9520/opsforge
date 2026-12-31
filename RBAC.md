# OpsForge RBAC

## Roles

- `viewer`: read and replay only
- `operator`: read, replay, submit, cancel, project write
- `approver`: read, replay, approve, reject, cancel
- `admin`: all operations, including settings write

## API
Send `X-OpsForge-Role` with the operator role. The access-code gate remains independent and may be enabled through `OPSFORGE_ACCESS_CODE`.

## Server Authority
The UI is untrusted. Policy, budget, approval, scope, and mutation decisions remain server-side. RBAC is an API/UI capability layer and never replaces deterministic policy gates or approval queue enforcement.
