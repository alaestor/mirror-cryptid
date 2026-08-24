# Project-wide flake declarations: what this flake is, what it builds for, and the two
# inputs every other module can assume exist.
{
  nucleus.enable = true;
  nucleus.description = "Declarative credential lifecycle management";

  nucleus.inputs = {
    nixpkgs.url = "nixpkgs/nixos-unstable";
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };
  };

  # LUKS and the smartcard tooling are Linux-only; there is no portable story to lose.
  systems = [
    "x86_64-linux"
    "aarch64-linux"
  ];
}
