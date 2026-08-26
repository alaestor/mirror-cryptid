# The age credential plugin. `cryptid.plugins.age` is the pure-eval devtool registration
# `checks.schema`'s fixture corpus and `flake.lib.evalSchema` read; `packages.cryptid-plugin-age`
# is the composed runtime package, built with `mkCryptidPlugin` around the same schema
# module. Both point at one authored file, the same known wart `pgp.nix` carries; see
# ADR-0041's last `Considered` entry.
#
# First-party plugins are Python in the same tree as core (ADR-0020), but `age` cannot ship
# as an entry point of the `cryptid` derivation itself: its `pname` has to be
# `cryptid-plugin-age`, not `cryptid`, for the naming convention `mkCryptidPlugin` relies
# on. It shares the source tree and language with core (ADR-0020 binds those, not the
# derivation) but builds as its own package.
top@{ ... }:
{
  cryptid.plugins.age = ./_schema/age.nix;

  perSystem =
    { pkgs, lib, ... }:
    {
      packages.cryptid-plugin-age =
        top.config.flake.lib.mkCryptidPlugin
          {
            name = "age";
            module = ./_schema/age.nix;
          }
          (
            pkgs.python3Packages.buildPythonApplication {
              pname = "cryptid-plugin-age";
              version = "0.0.0";
              pyproject = true;

              src = lib.fileset.toSource {
                root = ../..;
                fileset = lib.fileset.unions [
                  ../../src
                  ../../pyproject.toml
                ];
              };

              build-system = [ pkgs.python3Packages.setuptools ];

              # Core is standard library only (ADR-0020); so is a first-party plugin.
              dependencies = [ ];

              # The shared pyproject.toml declares `cryptid`'s own script too, since the
              # source tree is shared; that entry point belongs to the `cryptid` package,
              # not this one.
              postInstall = ''
                rm -f "$out/bin/cryptid"
              '';

              pythonImportsCheck = [ "cryptid.plugin_age" ];

              meta = {
                description = "age credential plugin for cryptid";
                mainProgram = "cryptid-plugin-age";
                platforms = lib.platforms.linux;
              };
            }
          );
    };
}
