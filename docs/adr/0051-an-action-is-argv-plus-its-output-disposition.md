# An action is argv plus what happens to its output

[ADR-0031](0031-printed-commands-come-from-the-plugin-not-from-core.md) puts the printed
command sequence in the plugin's own `plan` answer so that the printed form and the
performed form cannot drift, and they do not. What it guarantees is the *argv*. The `ssh`
plugin found the gap that leaves: `ssh-keygen -y` prints the public line on stdout and has
no `-o` flag, unlike `age-keygen -y`, so `apply` captures the output and writes it to the
artifact while `plan` prints a command that, run literally by a person, prints to their
terminal and produces nothing. Both halves are honest and the pair is still wrong, because
an operation is argv plus what happens to its output and the contract has no word for the
second part.

So **an action carries its output disposition alongside its `commands`**, structurally, and
core renders it — a captured stdout becomes a redirect in the printed sequence, the same way
`shlex.join` already renders the argv. This keeps core's rendering dumb, which is ADR-0031's
entire posture: core is not deciding anything about the mechanism, it is printing a field
the plugin filled in. And it restores the property that makes `explain` worth having, since
the audience for a printed sequence is a person reconstructing the work without cryptid, and
a sequence they cannot run is a sequence that has quietly stopped being a recovery aid.

The same shape covers the other place the tool fought the model. `ssh-keygen` writes `<f>`
and `<f>.pub` into one directory with no flag to separate them, so minting drops a second
copy of the public key inside the vault and the plugin removes it — real work in the
`secret` tree, correctly printed by `plan`, and the first action in any plugin whose only
purpose is to undo its own tool. An action that exists to move or remove what a tool
produced is the disposition being explicit rather than an anomaly.

**Considered:** letting the plugin bake the redirect into the printed text itself. Rejected
— the printed string then stops being argv, `shlex.join` is quoting something that is not a
command line, and core loses the ability to render the sequence any way but one.

**Considered:** documenting that `plan`'s output is indicative for commands that capture.
Rejected — "indicative" is the word for prose that has drifted, and this is the one place in
the system where the printed thing is supposed to be the performed thing.
