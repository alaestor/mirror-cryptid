# A plugin publishes a role vocabulary for the files it writes

[ADR-0079](0079-cryptid-answers-a-path-query-and-does-not-export.md)'s path query has to
answer at the resolution its caller actually wants, and that is a *file*, not a directory:
an export script wants alice's private key, not the box it sits in. But there is no "the"
file. [ADR-0023](0023-artifact-paths-are-derived-not-declared.md) left filenames to the
plugin, and every credential box holds several -- `pgp` writes `key.pgp`, `cert.pgp`, and
`revocation.pgp`; `ssh` writes `key` and `key.pub`; `age` writes `identity.txt` and
`recipient.txt`. `Generation.files()` says so in as many words: their names are the
plugin's business, not cryptid's.

So the query resolves a **role**: a plugin-published name for one of the files it writes,
mapped to that file's name. The plugin contract gains a verb answering that map, and the
query takes a role and can list the ones a target offers. Core does not interpret the
vocabulary -- it joins the filename onto the generation directory and refuses if it is not
there -- which is exactly the deal `export`'s keys already have
([plugins.md](../plugins.md)): a plugin publishing its own vocabulary in a map core reads
without understanding. This is a new mandatory verb on every plugin and therefore an
[ADR-0047](0047-the-plugin-contract-is-small-and-versioned-by-an-integer.md) contract
version bump, paid deliberately.

It is also what makes ADR-0079's escape-hatch consequence usable: "the private material of
X" is a sentence an operator can write without knowing which plugin owns X.

**Considered:** answering a directory only, leaving the caller to append the filename it
knows. Rejected -- it is free, but a script that hardcodes `key.pgp` has re-declared a
convention ADR-0023 says is the plugin's to change, and it breaks silently the day the
plugin changes it. That is the whole failure the derived path exists to prevent, reproduced
one level down.

**Considered:** a `--file` flag naming the filename literally, core joining and checking
existence. Rejected for the same reason with an extra one: it offers no way to discover the
vocabulary, so the operator reads a plugin's source to find out what is in the box. If the
contract bump is ever judged not worth paying, this is the fallback -- and adopting it means
recording that plugin filenames became public API by accident.
