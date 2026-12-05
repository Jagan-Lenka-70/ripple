# flask-ledger: a second sample, not Atlas

A small Flask service written to exercise conventions that Atlas does not have and that Ripple's built-in
lists do not name:

| Convention | Where | What Ripple needs to know |
|---|---|---|
| Routes declared with `@bp.route(..., methods=[...])` | `ledger/app.py` | read from the code |
| Request data read from the global `request` | `ledger/app.py` | read from the code |
| In-house SQL wrapper `store.run_query(sql)` | `ledger/store.py` | derived from the code (it passes `sql` to `execute`) |
| In-house guard `@staff_only` | `ledger/access.py` | a person approves it once (`ripple learn --approve`) |
| Shared library `warehouse.pull(sql)`, source not in this repository | `ledger/reports.py` | learned from a finding another tool reported (`ripple learn --from`) |

`findings/pentest.sarif` is the finding a later review reported and Ripple missed. `changes/new-report.patch`
is a later change that repeats the same mistake in a new function.
The walk-through is in `docs/LEARN.md`. Not a runnable service; it exists to be scanned.
