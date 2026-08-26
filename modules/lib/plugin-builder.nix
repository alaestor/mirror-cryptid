# `mkCryptidPlugin` as the flake exports it, so a third-party plugin can build a
# conforming package the same way `pgp` (`modules/plugins/pgp.nix`) does. See ADR-0041.
{ lib, ... }:
{
  flake.lib.mkCryptidPlugin = import ./_mk-cryptid-plugin.nix { inherit lib; };
}
