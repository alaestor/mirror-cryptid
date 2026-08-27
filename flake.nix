# DO-NOT-EDIT. Generated from nucleus declarations.
{
  description = "Declarative credential lifecycle management";

  outputs = inputs:
  inputs.flake-parts.lib.mkFlake { inherit inputs; } {
    imports = [ ./nucleus/flake-module.nix ./hardware-double/flake-module.nix ]
      ++ import ./nucleus/list-modules.nix ./modules;
  }
;

  inputs = {
  flake-parts = {
    inputs = {
      nixpkgs-lib = {
        follows = "nixpkgs";
      };
    };
    url = "github:hercules-ci/flake-parts";
  };
  nixpkgs = {
    url = "nixpkgs/nixos-unstable";
  };
};
}
