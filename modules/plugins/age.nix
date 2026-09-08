# The age credential plugin. `cryptid.plugins.age` is the pure-eval devtool registration
# `checks.schema`'s fixture corpus and `flake.lib.evalSchema` read; `packages.cryptid-plugin-age`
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

              dependencies = [ ];

              # The shared pyproject.toml declares `cryptid`'s own script too, since the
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
