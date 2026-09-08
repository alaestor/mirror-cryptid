# Revocation is a recipe-published artifact, not a role

**Corrected in place**, after a defect caught building on this ADR: it opened by claiming
"every credential box holds several" files, and that is not true. `age` writes
`identity.txt` to its secret box and `recipient.txt` to its public box -- two boxes, one
file each. `ssh` writes `key` and `key.pub` the same way. `age-encrypt` writes one file,
`sealed.age`, to its one box. Checked against every plugin's own `constants.py`, exactly
one box in the whole tree ever held more than one file: `pgp`'s public box, `cert.pgp` and
`revocation.pgp` together. A vocabulary verb sized to solve "a box holds several files" was
being built to solve a problem one plugin's one box actually had.

`pgp` writing both there was never a schema decision -- `cert.pgp` is the credential's
declared public half, the same role `recipient.txt` and `key.pub` play for `age` and
`ssh`. `revocation.pgp` is not that. It is a certificate *derived from* the credential,
computed once and needed rarely, the same shape a QR encoding of a paperkey backup already
has: an operation on a declared input producing a declared output with its own proof
([artifact-model.md](../artifact-model.md#recipes)). `age-encrypt`
([ADR-0071](0071-host-material-sealing-is-a-mechanism-the-age-plugin-publishes.md),
[ADR-0078](0078-a-mechanism-is-published-in-a-menu-and-names-its-own-arguments.md)) is the
precedent, not a special case: a mechanism whose `config` declares a reference to the
credential it works on, and whose one output is one file in its own box, with its own
generation history. This is also what
[ADR-0026](0026-a-generation-is-a-directory-named-timestamp-then-number.md) built the
generation-directory scheme for in the first place -- an artifact gets a directory, not a
filename prefix, precisely so any plugin output, including a derived one, can carry its own
retention history the way a credential's own files do. Revocation was always the kind of
thing that scheme was for; it just never moved into it.

So `pgp` publishes `revocation` as a recipe: input is a reference to the certification
credential ([ADR-0040](0040-credential-references-are-typed-edges-a-plugin-declares.md)'s
declared-reference shape, the same one `age-encrypt`'s `material`/`recipients` use), output
is `revocation.pgp`, alone, in its own `public`-class box, addressed by the target name the
operator gives that output -- ordinary schema, no new concept. `pgp`'s public box goes back
to holding exactly `cert.pgp`, matching every other plugin's public box.

**Consequence for [ADR-0079](0079-cryptid-answers-a-path-query-and-does-not-export.md):**
the path query needs no plugin-published filename vocabulary and no verb to carry one.
Every declared artifact -- credential, group, or output -- already resolves to exactly one
file, through the target grammar [ADR-0042](0042-any-declared-artifact-is-a-verb-target.md)
already gives every verb. `path <target>` joins that one file onto the resolved generation
and refuses if it is missing; there is nothing left for a role, a part, or any other name to
disambiguate. No mandatory verb, no `plugins.CONTRACT_VERSION` bump, no five-plugin
migration.

**What this does not reopen:** `age-encrypt`'s own two-input shape (`material`,
`recipients`) is unaffected -- those are two separate declared references, each resolving
to a target that itself holds one file, not one target with two files. Nothing about
credentials, groups, or the class a credential declares changes; only `pgp`'s revocation
certificate moves out of the public box and into its own recipe output.

**Considered:** keeping the vocabulary verb anyway, on the grounds that a future plugin
might legitimately need to publish several files from one box. Rejected on the evidence:
nothing in the tree today does, the one case that looked like it does not survive the
recipe/output pattern already in the schema, and a verb built against a hypothetical
future case is exactly the kind of contract surface [ADR-0003](0003-rules-forbid-policy-branching.md)'s
reasoning warns against shipping ahead of a real need.

**Considered:** a superseding ADR instead of correcting this one. Rejected, per the
standing convention for a terminology or scope defect caught before the design it changes
has shipped: `pgp` publishing recipe-derived revocation was the intention the
generation-directory scheme was already built to support: this ADR's number and its place
in the plan are unchanged, only what it says plugins do is.
