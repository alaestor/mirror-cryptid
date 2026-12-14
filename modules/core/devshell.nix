# The contributor shell carries the same pinned toolchain the package wraps, so working on
# cryptid and running it resolve the same binaries.
#
# `default` is tools-only: it does not include the `cryptid` package itself, deliberately —
# building it on every `nix develop` would slow down the common case of editing source and
# running tests. Use `nix run .` or `nix shell .` to run the built CLI, or
# `nix shell .#cryptid-with-tools` to put both `cryptid` and the pinned native tools on `$PATH`.
{
  perSystem =
    {
      pkgs,
      lib,
      config,
      ...
    }:
    {
      devShells.default = pkgs.mkShellNoCC {
        packages = lib.unique (
          [
            config.packages.hardware-double-python
            config.formatter
            pkgs.expect
            pkgs.ruff
            pkgs.shellcheck
          ]
          ++ builtins.attrValues (config.cryptid.tools // config.cryptid.ceremonyTools)
        );
      };
    };
}
