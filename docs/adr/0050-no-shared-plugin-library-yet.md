# No shared plugin library, and the layout question stays closed until there is one

With three plugins written the overlap is finally measurable rather than anticipated.
`cli.py` and `errors.py` are byte-identical between `plugin_age` and `plugin_ssh` once the
plugin's own name is substituted. `tool.run` differs by one optional parameter. Everything
else — `scope.check_scope`, `mint.prospective`, the `plan`/`apply`/`probe` skeletons — is
structurally parallel and textually different throughout: the same shape saying different
words, which is not duplication a library can absorb.

That is roughly two small files and one parameter, and it is under the bar. **No shared
library.** The thing that makes plugins agree is the conformance harness, not shared code:
a library would make cryptid's own three agree by construction while doing nothing at all
for the third-party author the contract exists for, which is the wrong lever on the right
problem. It also keeps [ADR-0020](0020-core-and-first-party-plugins-are-python.md)'s
legibility invariant simple — one plugin is one readable thing on the recovery medium,
rather than a thing plus a library it is meaningless without.

This closes a second question rather than leaving it hanging. A library plausibly could not
have stayed inside the single `src/`, single `pyproject.toml` layout the file split
(plan/06/01) deliberately kept: `dependencies = []` per plugin package and ADR-0041's "never
plugins bundled together" both point at each plugin becoming its own top-level Python
package, `src/cryptid-plugin-<name>/` with its own `package.nix`. **That layout stays closed,
and it stays closed because the library is not warranted** — not because nobody got round to
it. If the overlap ever grows into genuinely util-shaped common code rather than parallel
structure, both questions reopen together, and they should be answered together.

**Considered:** extracting the two identical files now, on the grounds that they are free to
extract and the duplication will only grow. Rejected — the cost of a fourth package and a
source-tree reshape is paid immediately and the benefit is speculative, which is the trade
[plugins.md](../plugins.md)'s YAGNI warning is about. Two files diverging later is a
cheap problem; a shared library that turns out to encode one plugin's assumptions is not.
