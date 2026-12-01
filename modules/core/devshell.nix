# The dev shell carries the same pinned toolchain the package wraps, so working on cryptid
# and running it resolve the same binaries.
#
# `default` is tools-only: it does not include the `cryptid` package itself, deliberately —
# building it on every `nix develop` would slow down the common case of just editing source
# and running the test suite. Use `nix run` (or build once and invoke the result) to exercise
# the built binary. `cryptid` is the same shell plus the built package, for when you actually
# want it on `$PATH`.
{
  perSystem =
    { pkgs, config, ... }:
    let
      development = [
        config.packages.hardware-double-python
        config.formatter
        pkgs.expect
        pkgs.ruff
      ]
      ++ builtins.attrValues (config.cryptid.tools // config.cryptid.ceremonyTools);
    in
    {
      devShells.default = pkgs.mkShellNoCC {
        packages = development;
      };

      devShells.cryptid = pkgs.mkShellNoCC {
        packages = development ++ [ config.packages.cryptid ];
      };

      devShells.ceremony = pkgs.mkShellNoCC {
        packages = builtins.attrValues (config.cryptid.tools // config.cryptid.ceremonyTools) ++ [
          config.packages.cryptid
        ];
      };
    };
}
