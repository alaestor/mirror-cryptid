# `mkCryptidPlugin` as the flake exports it, so a third-party plugin can build a
{ lib, ... }:
{
  flake.lib.mkCryptidPlugin = import ./_mk-cryptid-plugin.nix { inherit lib; };
}
