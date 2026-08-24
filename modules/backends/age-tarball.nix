# The age-tarball vault backend. It exists this early to keep the backend interface from
# being shaped by LUKS alone; its implementation arrives with 06-vault-age-tarball.
{
  flake.modules.cryptidBackend.age-tarball = { };
}
