# The PGP credential plugin. Registering the module is what puts `pgp` in the `type` enum;
# its rules and executable arrive with 08-pgp-primary.
{
  cryptid.plugins.pgp = ./_schema/pgp.nix;
}
