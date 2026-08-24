# Project-wide flake declarations: what this flake is, what it builds for, and the two
# inputs every other module can assume exist.
{ lib, ... }:
{
  # `lib` is a freeform flake output, which flake-parts allows only one module to define.
  # Declaring it lets each module contribute its own piece.
  options.flake.lib = lib.mkOption {
    type = lib.types.lazyAttrsOf lib.types.raw;
    default = { };
    description = "Functions and derived values this flake exports.";
  };

  config.nucleus.enable = true;
  config.nucleus.description = "Declarative credential lifecycle management";

  config.nucleus.inputs = {
    nixpkgs.url = "nixpkgs/nixos-unstable";
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };
  };

  # LUKS and the smartcard tooling are Linux-only; there is no portable story to lose.
  config.systems = [
    "x86_64-linux"
    "aarch64-linux"
  ];
}
