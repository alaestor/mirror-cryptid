# The age-tarball vault backend. Registering the module is what puts `age-tarball` in the
# `vault.provider` enum; the implementation is `src/cryptid/age.py`. It exists to keep the
# backend interface from being shaped by LUKS alone.
{
  flake.modules.cryptidBackend.age-tarball = { };
}
