# A generation is a directory named `<write-timestamp>@<N>`

[artifact-model.md](../artifact-model.md#generations) leaves the physical retention scheme
to [state.md](../state.md), and state.md fixes the two identifiers without fixing the
name. The name is:

```
public/pgp/alice/primary/20250714T093000@1/
├── cert.asc          # the plugin's own filename, cryptid's business only to place
└── metadata
```

Timestamp first, because state.md's rule is that the newest write-timestamp is current,
discovered by listing and sorting. `ls` sorts that name chronologically for free, where
`@N` first would sort `@10` before `@2` and turn "current" into a parse. The timestamp is
UTC, so listing and sorting stays chronological across machines rather than only usually.
`@N` still reads where an operator looks for it and still greps.

A directory rather than a filename prefix, because a plugin produces however many files it
wants inside its own box and the metadata file has to sit beside them. That also gives the
atomic commit [ADR-0011](0011-irreversible-operations-commit-atomically.md) requires a place
to land: the material is built in `<timestamp>@<N>.staging` next to its destination and
renamed into place in one step, which is atomic within a directory in a way a
cross-filesystem copy is not. Beside, not in `/tmp`, since secret material must never be
written outside the vault even in passing. A failed operation removes the staging
directory, and one that survives a crash is visibly not a generation to cryptid's reader
and to a person's.

The metadata file is plain `key: value` lines:

```
created: 20250714T093000
deployed: builder
```

State is hand-writable or it is nothing, and this is the format a person edits correctly
on the first try with no reference open. An unknown key is refused rather than ignored,
because a silently dropped line is exactly the drift the record exists to avoid.

Numbers come from the directory, which is the whole point of having no counter file: the
next number is one past the highest on disk. That makes "assigned once and never reused"
true as long as nothing removes the highest, and retention only ever takes from the old
end. A person who deletes the newest generation by hand can reintroduce a number, and that
is the correct tradeoff — the alternative is a counter file that can desync from the
directory it counts, which is the one failure mode the directory-is-the-record model is
built to exclude.

**Considered:** the legacy scripts' timestamp-prefixed *filenames*
(`20250714T093000-cert.asc`). Rejected — it makes cryptid rewrite names a plugin chose,
which is exactly the line state.md draws around a plugin's box, and it leaves the metadata
file nowhere natural to live.

**Considered:** JSON or TOML for the metadata. Rejected — two fields do not need a parser,
`cat` should explain the file with nothing else open, and a `json.dump` of two strings
invites a third field, then a nested one, then a record that competes with the schema for
authority.
