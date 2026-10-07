This is a stack. Items are taken from the top and deleted from the list when the task is committed. Sorting is best-effort and may change to reflect implementation facts or mere convenience.

# Tasks

- Close the secondary-token rehearsal gap before live execution. The production-derived schema
  reaches SSH CA import, but the PIV double rejects the import APDU. Model and test that import,
  then pass the full simulated ceremony without omitting the CA. Review the recorded run design
  and live schema again before requesting approval for destructive operations.

- Conduct and record that run after approving its exact destructive steps. Capture the code
  revision, schema, token serial, sanitized plan and outcomes, whole-schema `proof` and `verify`,
  observed PIN and touch behavior, and recovery instructions. If it passes, update the live-fire
  checklist, README's hardware warning, and operating documentation to state what was actually
  tested and what remains unproven; do not equate one passing run with general production readiness.

- Revisit migration only after the acceptance run. Inventory legacy identity types and formats
  without copying secrets into the repository; decide whether a reviewed one-off importer or a
  supported import path is warranted. Rehearse on copies and require matching public material,
  generations, `proof`, `verify`, and a rollback plan before any production cutover.
