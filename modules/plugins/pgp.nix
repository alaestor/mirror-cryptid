# The PGP credential plugin. `cryptid.plugins.pgp` is the pure-eval devtool registration
# `checks.schema`'s fixture corpus and `flake.lib.evalSchema` read; `packages.cryptid-plugin-pgp`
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

              dependencies = [ ];

              # The shared pyproject.toml declares every script; export only this plugin.
              postInstall = ''
                rm -f "$out/bin/cryptid"
                rm -f "$out/bin/cryptid-plugin-age"
                rm -f "$out/bin/cryptid-plugin-ssh"
                rm -f "$out/bin/cryptid-plugin-yubikey"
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
