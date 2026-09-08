# Cryptid answers a path query and does not export

`plan/13-the-path-query` opened with a `deployments.<name>` block: a declared layout
naming artifacts and the paths they are copied to, outside the app home. That block is
**not built**. Cryptid instead answers a **path query** -- given an artifact target, where
is it on disk -- and copying, encrypting, and deploying stop being cryptid's concern
entirely. Export is a script the operator writes, and cryptid's contribution to it is one
answer it is uniquely able to give.

A declared layout has to answer drift, collision, permissions, ownership, and re-run
semantics: every invariant [ADR-0013](0013-app-home-schema-is-cryptids-sole-operating-source-of-truth.md)
and [ADR-0015](../.old/adr/0015-app-home-directory-is-a-private-artifact-store-not-the-nix-store.md)
gave cryptid inside the app home, re-litigated outside it where cryptid has no authority to
enforce them and no way to observe a violation. The query answers none of those because it
promises none of them. What the operator actually lacked was never the copying -- `cp` is
not the hard part -- it was knowing where a thing is, since
[ADR-0023](../.old/adr/0023-artifact-paths-are-derived-not-declared.md) made the path derived precisely
so nobody has to write it down. A query hands back the derivation instead of making the
operator re-implement it.

**A `secret`-class artifact is answerable, when the vault is open.** This is the crux, and
[ADR-0071](../.old/adr/0071-host-material-sealing-is-a-mechanism-the-age-plugin-publishes.md) does not
settle it: that ADR refused an *external sealer* because it would need vault access or raw
private material handed to it. A path query hands out neither. It hands back a locator to a
file the caller can already `ls`, because `vault open` makes `private/` an ordinary
directory that outlives the invocation ([state.md](../.old/state.md#the-vault-is-cryptids-responsibility)). The
confidentiality boundary is the **vault**, not cryptid's process: once the operator opened
it, refusing to name the path buys no confidentiality and costs them a hand-written path
that rots silently when the derivation changes. With the vault shut the query cannot answer
even if it wanted to -- the disk state is the only state it has -- so "vault closed" is an
ordinary refusal, not a policy.

Secrets are in fact the *primary* target: sealed blobs and private material are what an
export script exists to move.

**The current generation is the artifact; older generations are backup and posterity.** The
query answers for the newest generation by default and takes an explicit one on request,
and it can list what exists. The opening position had it *name* a generation mandatorily,
inherited from the layout shape where an unpinned layout makes a deploy irreproducible; for
a re-running script the overwhelmingly common intent is "what is current", and mandating a
name means every script asks two questions to ask one.

**A target that is declared but never applied is an error**, not a would-be path. "Where is
X" and "where would X go" are different questions; conflating them means a deploy script
copies from a directory that does not exist and produces an empty deployment in silence.
The second question is `plan`'s and `explain`'s already.

**It is its own verb, and its plain output is stable.** Not `explain`, which is prose for a
human about a *rule* and whose signature is `<target> <operation>`; this asks about an
artifact instance and its generation, and is called from scripts. Its target grammar is the
existing one ([ADR-0042](../.old/adr/0042-any-declared-artifact-is-a-verb-target.md)) unchanged -- a
second resolver would eventually disagree with the first, and surface as `proof` finding a
target `path` cannot. One absolute path on stdout is a compatibility surface from the first
script that consumes it, so it is declared stable and everything else grows in `--json`,
additively. Calling it unstable pre-v1.0 would not stop scripts depending on it; it would
only make the breakage defensible.

**Consequence: the deferred escape hatch is served here, and closed.**
[plugins.md](../plugins.md)'s open note -- transforming material against a public key
cryptid never minted, a host's SSH key or a colleague's certificate -- stops being a design
question. Naming foreign material in the schema stays a non-goal; an operator who can
locate the material performs the transformation themselves, outside the artifact graph.
What it produces is unproven and unversioned, which was always that hatch's trade; the
difference is that cryptid no longer needs an operator-supplied mechanism inside a graph
whose whole value is that everything in it is versioned and provable.

**Considered:** shipping the query now and the declared layout later, built on it. Rejected
-- it invites designing the query to leave room for a block that may never be wanted, and
the evidence for that block does not exist yet. If every operator's export script turns out
to be the same script, that is the evidence, and it can be read then.

**Considered:** answering for `public`-class artifacts only, on the grounds that sealing is
the sanctioned way secret material leaves. Rejected: it makes the query useless for the
case the segment exists to serve, and it guards a boundary the open vault has already
opened.
