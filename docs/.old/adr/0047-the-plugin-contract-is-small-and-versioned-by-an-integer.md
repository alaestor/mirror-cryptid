# The plugin contract is what a third party cannot be conformant without, versioned by one integer

Three plugins exist and three of them answer `export` differently: `pgp` returns a
certificate, `age` returns `recipient`, `ssh` returns `line` and `path` because what an
operator wants there is text to paste rather than a path to a file of cryptid's. The same
divergence holds for `describe` and for `probe`'s `observed`. It reads like a defect, and
the reflex on finding it at the third plugin is to agree a shape. That reflex is what
[plugins.md](../plugins.md)'s YAGNI warning exists to stop, and this decision names the
criterion that stops it.

**A behaviour is contract if and only if a third party's plugin is unusable without it.**
Everything cryptid's own plugins merely happen to share is convention, and convention is
free to differ. The floor under that test is core's own correctness: `probe`'s `facts` is
contract because core diffs it, the JSON-on-stdio framing is contract because core parses
it ([ADR-0021](0021-plugin-wire-format-is-json-on-stdio.md)), the verb set is contract
because core dispatches on it. `export`'s key names are read by no one but `explain` and a
human, so three shapes is the correct number of shapes and agreeing a fourth would be an
ABI invented against nothing.

The consequence worth stating plainly, because a future reader will otherwise try to fix
it: the conformance harness asserts that a plugin *answered in the contract's shape*, never
that it used a particular vocabulary inside its own answer. A plugin whose `export` returns
a key core has never heard of is conformant. This is the same posture
[ADR-0038](../.old/adr/0038-judgment-follows-scope.md) already takes about the schema — core judges
only what core declared — applied to the wire.

**The contract carries a version, and the version is a single monotonic integer** in
`describe`'s response, per that verb's existing role as the plugin's self-description. Core
refuses an integer it does not recognise, loudly, and there is no negotiation. There is one
implementation of core and the contract is small; a semver range is machinery for an
ecosystem that does not exist, and its failure mode — a match that silently fails to match
— is less legible than a refusal naming two numbers.

**Considered:** a declared feature or capability set instead of a version. Rejected for the
reason [ADR-0043](../.old/adr/0043-proof-is-mandatory-and-answers-per-target.md) already rejected a verb
list on `describe`: it makes a plugin state its capability twice, once as a declaration and
once by behaving accordingly, and the declaration is the copy that can be wrong.

**Considered:** agreeing `export`'s shape now, on the grounds that three plugins is the
sample size the YAGNI warning asked for. Rejected — the warning asks for three plugins
before extracting *the contract*, and the evidence three plugins produced is that this
particular surface has no shared shape to extract. Extracting one anyway would mean core
holding a vocabulary it never reads, which is precisely the second implementation
[ADR-0031](../.old/adr/0031-printed-commands-come-from-the-plugin-not-from-core.md) refuses elsewhere.
