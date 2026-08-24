# The PGP credential plugin. Registering the module is what puts `pgp` in the `type` enum;
# the executable core calls is `cryptid-plugin-pgp`, an entry point of the cryptid package
# itself, because first-party plugins are Python in the same tree (ADR-0020).
{
  cryptid.plugins.pgp = ./_schema/pgp.nix;
}
