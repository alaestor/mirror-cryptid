# The LUKS vault backend. Registering the module is what puts `luks` in the
# `vault.provider` enum; its implementation arrives with 05-vault-interface-and-luks.
{
  flake.modules.cryptidBackend.luks = { };
}
