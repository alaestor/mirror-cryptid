---
status: mechanism refined by ADR-0010
---

# Algorithm choice is per-credential policy; pairwise compatibility is a protocol requirement

Which algorithm a credential uses (an SSH key type, whether age recipients are
post-quantum) is a schema-declared parameter per credential or plugin — the protocol takes
no side. What the protocol does require: a resident key and its break-glass key, sharing a
recovery relationship, must use compatible algorithms. This was decided after diagnosing a
live bug — an existing age break-glass key generated post-quantum against a conventional
resident key, silently non-functional — and recognizing the fix isn't "ban post-quantum,"
it's "validate that paired credentials agree." The compatibility check itself is a
group-policy evaluation, not this doc's mechanism — see `artifact-model.md`.
