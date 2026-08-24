# The PGP credential plugin. Registering the module is what puts `pgp` in the `type` enum;
# its schema options and rules arrive with 08-pgp-primary.
{
  flake.modules.cryptidPlugin.pgp = { };
}
