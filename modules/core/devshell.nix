# The dev shell carries the same pinned toolchain the package wraps, so working on cryptid
# and running it resolve the same binaries.
{
  perSystem =
    { pkgs, config, ... }:
    {
      devShells.default = pkgs.mkShellNoCC {
        packages = builtins.attrValues config.cryptid.tools ++ [
          pkgs.python3
          config.formatter
        ];
      };
    };
}
