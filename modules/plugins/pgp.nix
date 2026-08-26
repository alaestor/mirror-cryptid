# The PGP credential plugin. `cryptid.plugins.pgp` is the pure-eval devtool registration
# `checks.schema`'s fixture corpus and `flake.lib.evalSchema` read; `packages.cryptid-plugin-pgp`
# is the composed runtime package, built with `mkCryptidPlugin` around the same schema
# module. Both point at one authored file — this dual registration is a known wart, kept
# deliberately rather than solved; see ADR-0041's last `Considered` entry.
#
# First-party plugins are Python in the same tree as core (ADR-0020), but `pgp` cannot
# ship as an entry point of the `cryptid` derivation itself: its `pname` has to be
# `cryptid-plugin-pgp`, not `cryptid`, for the naming convention `mkCryptidPlugin` relies
# on. It shares the source tree and language with core (ADR-0020 binds those, not the
# derivation) but builds as its own package.
top@{ ... }:
{
  cryptid.plugins.pgp = ./_schema/pgp.nix;

  perSystem =
    { pkgs, lib, ... }:
    {
      packages.cryptid-plugin-pgp =
        top.config.flake.lib.mkCryptidPlugin
          {
            name = "pgp";
            module = ./_schema/pgp.nix;
          }
          (
            pkgs.python3Packages.buildPythonApplication {
              pname = "cryptid-plugin-pgp";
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

              pythonImportsCheck = [ "cryptid.plugin_pgp" ];

              meta = {
                description = "PGP credential plugin for cryptid";
                mainProgram = "cryptid-plugin-pgp";
                platforms = lib.platforms.linux;
              };
            }
          );
    };
}
