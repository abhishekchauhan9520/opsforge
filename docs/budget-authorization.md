# Atomic budget authorization

OpsForge keeps the global hosted-inference budget local and process-safe. It
does not require a hosted billing service or a network dependency.

## Storage

The authoritative ledger is `runs/_daily_budget.sqlite3`, adjacent to the
legacy compatibility mirror `runs/_daily_budget.json`. SQLite stores:

- `budget_daily_spend`: committed spend grouped by UTC day.
- `budget_reservations`: in-flight, committed, released, and expired provider
  call holds, including organization and mission identifiers.

The existing JSON spend total is imported once per UTC-day row when the SQLite
ledger is first created. Future commits update the JSON mirror for backward
compatibility, but SQLite remains authoritative. Back up both files together.

## Request lifecycle

For hosted providers, the gateway estimates cost using the input token estimate
and the configured maximum output tokens, then creates a reservation before it
invokes the provider. A `BEGIN IMMEDIATE` transaction performs the spend check
and reservation insert atomically across API and worker processes.

On successful response, the reservation is converted to the actual estimated
token cost. The reserved amount is replaced by the actual amount, so unused
headroom is returned. Definitive request failures release their hold. Local and
free providers do not create reservations and remain independent of hosted INR
caps.

## Uncertain requests

A timeout or transient provider outage may occur after the remote service has
accepted a request. In that case, OpsForge keeps the reservation instead of
releasing money that may already have been spent. After the 15-minute reservation
TTL, a subsequent reservation operation conservatively finalizes the hold at
its reserved estimate. A late provider result can reconcile that estimate to
the actual token estimate. This favors avoiding overspend over an optimistic
remaining-budget display.

## Limits and operational notes

- `OPSFORGE_DAILY_INR_CAP` controls the global UTC-day hosted budget. A value
  of zero disables the global cap, matching the previous setting semantics.
- A mission's `OpsState.max_inr` is reserved against before hosted calls.
  A zero mission cap blocks hosted calls for that mission.
- Reservations are tagged with organization and mission IDs for accounting.
  The active global cap and the per-mission cap are enforced here; the
  organization-level `BudgetPolicy` model is not yet wired to this service.
- `/api/budget` reports committed spend, reserved spend, remaining budget, and
  the global daily cap separately.
- If a process dies with a provider request in flight, its reservation remains
  held until it is conservatively finalized. Operators should reconcile
  unusually large expired reservations against provider invoices before
  adjusting the ledger manually.
