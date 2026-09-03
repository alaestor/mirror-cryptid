# A landing is addressed per side, not per pairing

`CONTEXT.md`'s **Path query** entry states, unqualified: "every declared artifact resolves
to exactly one file per generation." A **landing** is the one artifact that does not.
[ADR-0067](0067-a-hardware-credentials-stub-is-secret-class.md) gave a landing's plugin the
right to write to both boxes under one name -- a stub on the `secret` side, a record on the
`public` side -- and `modules/lib/_schema/eval.nix` gives the flattened
`landings.<credential>.<device>` name no `class` of its own as a result: "a question for the
side being written, not for the target as a whole." `path` refuses a landing target outright
([plan/13-deployment-projection/03-the-path-verb.md](../../plan/13-deployment-projection/03-the-path-verb.md)'s
"What landed") because `attributes["class"]` is the only thing it knows how to resolve
through, and a landing has none. That refusal was never its own decision; it is a gap the
task file and a since-written memory carried, not an ADR.

`CONTEXT.md`'s **Confidentiality class** entry makes the same claim more generally: "every
artifact is exactly one of `secret` or `public`." A landing's flattened name is the one
place in the schema that is currently false.

## The fix is in the name, not in `path`

`eval.nix` flattens `landings.<credential>.<device>` to one name today. It flattens to two
instead, one per side:

```
landings."alice/encrypt"."yubikey-primary".secret
landings."alice/encrypt"."yubikey-primary".public
```

Each carries its own `class`, exactly as a credential, group, or output already does. Each
resolves to the one file the owning plugin writes there: `age`'s `STUB` on `.secret`,
`recipient.txt` on `.public`; `pgp`'s `landing.json` on `.public` alone, since `oct` keeps no
keyring and a PGP landing has no secret side at all
([ADR-0067](0067-a-hardware-credentials-stub-is-secret-class.md)). `path` needs no
landing-specific case afterward -- it resolves either name through the same
`attributes["class"]` lookup it already uses for everything else, and the refusal in
`path.py` is deleted along with its reason for existing.

## The record is not a second artifact on the side that has one

Splitting the name is not sufficient by itself. `age`'s `.public` side writes two files
today, `recipient.txt` and `landing.json` -- the recipient a landing produces, and a record
of what `oct status`-equivalent state the plugin observed when it wrote it. The second is not
a competing artifact; it is bookkeeping the plugin keeps about the pairing, the same role
`landing.json` already plays as `pgp`'s *only* file. It does not become a `path`-addressable
name. `age`'s `.public` side resolves to `recipient.txt` alone; `landing.json` stays a file
the plugin writes and reads back itself, never a target.

## This does not reopen ADR-0080's revocation split

[ADR-0080](0080-revocation-is-a-recipe-published-artifact-not-a-role.md) split
`pgp-revoke` out of a credential's box because a revocation has its own lifecycle: minted
once, later, deliberately, maybe never, by its own recipe invocation. A landing's two sides
have no such independence. Both are written in one staged commit, at one apply, under one
shared generation timestamp (`plugin_age/landing.py`'s `staged_secret`/`staged_public` pair,
committed together) -- that pairing is a correctness property, not an implementation detail,
since a stub and a recipient that drifted apart would describe a state no token can actually
be in. Splitting the *name* two ways does not split the *recipe*: `landingRecipes` stays
exactly what it is, one recipe, one atomic write, producing both sides' files at once. The
two names it produces are two views onto that one write, not two independently re-appliable
things.

## Considered

**A pseudo-class, `metadata`, third alongside `secret`/`public`.** Rejected: it conflates two
different questions. `class` answers which tree an artifact's confidentiality tier puts it
in; whether a file is the genuine article or the plugin's own bookkeeping about it is a
different axis entirely, and every plugin already has files of the second kind (`landing.json`
for both `age` and `pgp`) without needing a third tree to hold them in. They are not
`path`-addressable at all, so they need no `class`, pseudo or otherwise.

**A `--side secret|public` flag on `path`, resolving the existing unclassed name.**
Rejected: it keeps a landing's name meaning something other kinds' names do not -- one target
resolving to a *choice* of file rather than a file -- and reopens exactly the ambiguity
ADR-0080 closed for `pgp`'s public box. `CONTEXT.md`'s **Path query** entry would keep its
false universal claim, just moved one level down into a flag `path` alone understands.
Splitting the name costs a naming convention; the flag costs the invariant.

**Leaving the refusal as `path`'s answer for landings, permanently.** Rejected: it was
never a decision, only an absence of one, and it leaves the one target kind a hardware-backed
credential's stub or recipient lives at unreachable by the query the segment exists to serve
-- exactly the primary case [ADR-0079](0079-cryptid-answers-a-path-query-and-does-not-export.md)
says secrets are.
