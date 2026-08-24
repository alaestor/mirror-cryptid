# The LUKS vault backend. Registering the module is what puts `luks` in the
# `vault.provider` enum; the implementation is `src/cryptid/luks.py`.
{
  flake.modules.cryptidBackend.luks = { };
}
