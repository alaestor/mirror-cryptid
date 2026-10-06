This is a stack. Items are taken from the top and deleted from the list when the task is committed. Sorting is best-effort and may change to reflect implementation facts or mere convenience.

# Tasks

- Record the artifact-identity decision in an ADR before changing code. Public and private
  material produced from one credential need independently addressable artifact names,
  generations, dependencies, paths, and proofs. Preserve ADR 0008's rule that `path` returns one
  file and ADR 0033's per-side addressing for landings; extend the same explicit addressing to
  credential artifacts rather than hiding their public side behind a secret-class target.

- Implement independently addressable public and private credential artifacts. Groups and
  outputs must name the public or private artifact they consume. Preserve atomic generation
  commits and ADR 0022's dependency closure; deriving a public half from private material must
  not make a generative downstream operation implicit.

- Record the policy semantics in an ADR. `maxExposure` states the furthest permitted reach of
  private material; it does not state origin, current location, or extractability. Supersede the
  part of ADR 0037 that calls a vault-minted subkey copied to a token `offline`: under the new
  definition its maximum exposure is `hardware`, while `copy-to-card` records its origin.

- Make the landing recipe the sole declaration of private-material origin, as required by ADR
  0029. A vault-minted credential has a private vault artifact. A `generate-on-card` landing has
  no vault private artifact. A `copy-to-card` landing consumes a vault private artifact. Remove
  dispatch and artifact-resolution branches that infer origin from `exposure`; reject ambiguous
  combinations at evaluation.

- Move credential lifecycle constraints under `policy`. Replace top-level `exposure` with
  mandatory `policy.maxExposure` and top-level `rotationCadence` with mandatory
  `policy.rotationCadence`. Treat both as operator judgment. In accordance with ADR 0011, rules
  may validate these constraints but must not select operations by branching on them.

- Migrate the schema, manifest, plugins, diagnostics, fixtures, production prototype, and user
  documentation to `policy.maxExposure` and `policy.rotationCadence`. In the production
  prototype, PGP material copied from the vault to a token permits hardware exposure. An age or
  SSH key generated on a token also permits hardware exposure, while its landing recipe records
  that the private material never existed as a file. Keep group `policy.max-exposure` behavior
  consistent or rename it in the same change.

- Add `signing` to the SSH plugin's supported capabilities. Describe an SSH CA key as a signing
  credential; record its CA role in `meta.description` unless that role later changes Cryptid's
  mechanics or diagnostics. Certificate issuance policy remains outside the schema. Do not add
  `copy-to-card` to the existing FIDO2 landing: ADR 0029 records that FIDO2 cannot import private
  keys. Any future import-capable SSH landing must name a different concrete mechanism.
