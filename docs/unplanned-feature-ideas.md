# Unplanned feature ideas

Ideas surfaced during design that are real but not designed, not scoped, and not
committed to. No promise any of these ship. Recorded so they aren't lost, not so they're
tracked.

- **Prune command.** An explicit, operator-invoked "keep last N generations" operation.
  Nothing in the schema or state model depends on it existing; garbage collection works
  without it, and it can be bolted on later without touching anything designed so far.
- **Attestation via hashing.** Hash an artifact's contents (possibly twice — once from
  inside the vault, once from outside) to support later integrity attestation. Closer to
  `protocol.md`'s proof/verify territory than to state.md's record keeping.
- **Journal as attestation.** A curated record of "what cryptid did, when" that doubles
  as an attestation mechanism, going beyond the plain lifecycle-event journal already
  described (and deliberately left unbuilt) in [state.md](state.md).
- **Git for generation history.** Using git itself as the versioning/history mechanism
  for generations, instead of (or alongside) the datetime-suffix scheme. Only mentioned
  in passing, worth not losing.
- **`extension.<name>` schema escape hatch.** A candidate namespace for consumer-owned
  data (export destinations, etc.) that core cryptid would validate the presence of but
  not interpret. Raised while designing `state.md`'s export mechanism and again while
  designing [plugins.md](plugins.md), and explicitly deferred both times — not needed by
  anything currently designed. Sketch preserved here rather than re-derived from scratch
  if it resurfaces: `extension.export = [{ artifact = "name"; path = "/dest"; }]`.
