# An identity names its primary key by reference, not by declaring it inline

`schema.md`'s sketch has `identity.alice.primary` be a credential declaration written
where it stands, with its own `type`, `exposure`, and `expiry`. It is now a reference to
a name in `credentials`:

```nix
identity.alice = {
  userids = [ "Alice Adams <alice@example.org>" ];
  primary = "alice/primary";
};
```

An inline declaration puts a credential somewhere other than `credentials`, which means
the answer to "what credentials do I have" is no longer one block an operator can read.
[schema.md](../schema.md#nothing-is-inferred) rejects a credential that exists without
being visibly declared; a credential declared in a second place is a milder version of
the same problem, and it gets worse with every plugin that grows a top-level block of its
own. Every credential is declared exactly once, in `credentials`, and everything else
points at it by name — the same way `recovery` and a group's `members` already do.

The reference is checked at evaluation: the name must exist, and it must resolve to a
`pgp` credential whose `purpose` is `certification`. A subkey cannot certify, so naming
one is a refusal with a fixture.

This costs the sketch's one genuine convenience, which is that a primary key read as part
of the identity it speaks for. The name carries that instead. `alice/primary` next to
`alice/card-sign` is a soft relation in schema.md's sense, legible to a human and
meaningless to cryptid, which is where naming conventions belong.

**Considered:** allowing both, with the inline form as sugar that desugars into a
`credentials` entry. Rejected — two ways to declare one thing, and the sugar conjures a
`credentials` entry the operator never wrote, which is the inference schema.md forbids.

**Considered:** dropping `identity` and marking the primary with a field on the
credential itself. Rejected — `userids` have to live somewhere, an identity can be a role
rather than a person, and the primary-certifies-subkey relation is PGP's hard relation
([ADR-0012](0012-schema-is-a-nix-module-system-with-a-shared-base.md)). Flattening it
into the credential base would push a PGP concept into core.
