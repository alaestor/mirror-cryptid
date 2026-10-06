This is a stack. Items are taken from the top and deleted from the list when the task is committed. Sorting is best-effort and may change to reflect implementation facts or mere convenience.

# Tasks

- Implement independently addressable public and private credential artifacts. Groups and
  outputs must name the public or private artifact they consume. Preserve atomic generation
  commits and ADR 0022's dependency closure; deriving a public half from private material must
  not make a generative downstream operation implicit.

- Make the landing recipe the sole declaration of private-material origin, as required by ADR
  0029. A vault-minted credential has a private vault artifact. A `generate-on-card` landing has
  no vault private artifact. A `copy-to-card` landing consumes a vault private artifact. Remove
  dispatch and artifact-resolution branches that infer origin from `maxExposure`; reject
  ambiguous combinations at evaluation. Treat policy as a constraint, not a dispatch input,
  in accordance with ADR 0011 and ADR 0041. Correct ADR 0029's outdated claim that SSH only
  publishes `generate-on-card`: PIV import is a distinct `copy-to-piv` recipe, not FIDO2 import.

- Devise a controlled live-hardware acceptance run on the secondary YubiKey, serial `33205814`.
  Inventory its current applet state first. Use a disposable vault and an isolated schema that
  cannot target the primary token, serial `27413718`. Define the operations, destructive effects,
  expected PIN and touch interactions, proof and recovery checks, and evidence to record before
  requesting approval for any reset or slot replacement.

- Conduct and record that run after approving its exact destructive steps. Capture the code
  revision, schema, token serial, sanitized plan and outcomes, whole-schema `proof` and `verify`,
  observed PIN and touch behavior, and recovery instructions. If it passes, update the live-fire
  checklist, README's hardware warning, and operating documentation to state what was actually
  tested and what remains unproven; do not equate one passing run with general production readiness.

- Revisit migration only after the acceptance run. Inventory legacy identity types and formats
  without copying secrets into the repository; decide whether a reviewed one-off importer or a
  supported import path is warranted. Rehearse on copies and require matching public material,
  generations, `proof`, `verify`, and a rollback plan before any production cutover.
