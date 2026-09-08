# Cryptid operates on the schema copy in the app home directory; upstream sources are out of scope

Cryptid reads its schema from the app home directory, alongside the vault and the rest of
its state — never from a flake, a dotfiles repo, or any other external location.
An operator may maintain their own outer source of truth (e.g. a declarative
`secrets.nix` vendored into a personal flake, itself producing the file that ends up in
the app home directory) but that's an entirely separate concern with its own scope,
outside anything cryptid knows about or depends on.

This follows from the same invariant already governing the app home directory generally
(CONTEXT.md: storage-agnostic, must be recoverable standalone): a schema cryptid could
only read out of a git-versioned flake would make the app home directory dependent on
external tooling to recover, which is exactly the coupling the recovery invariant rules
out. The app-home copy of the schema is, in that sense, just another artifact belonging
to cryptid's own state — recoverable the same way everything else there is.

**Trade-off:** this gives up "one true source of truth" tidiness (the schema now
plausibly exists in two places: the operator's outer flake and the app home directory)
in exchange for the app home directory remaining self-sufficient — recoverable without
external tooling, machine-agnostic about where the operator's own authoring source lives.
