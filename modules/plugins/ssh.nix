# The ssh credential plugin. `cryptid.plugins.ssh` is the pure-eval devtool registration
# `checks.schema`'s fixture corpus and `flake.lib.evalSchema` read; `packages.cryptid-plugin-ssh`
top@{ ... }:
{
  cryptid.plugins.ssh = ./_schema/ssh.nix;

  perSystem =
    { pkgs, lib, ... }:
    {
      packages.cryptid-plugin-ssh =
        top.config.flake.lib.mkCryptidPlugin
          {
            name = "ssh";
            module = ./_schema/ssh.nix;
          }
          (
            pkgs.python3Packages.buildPythonApplication {
              pname = "cryptid-plugin-ssh";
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

              pythonImportsCheck = [ "cryptid.plugin_ssh" ];

              meta = {
                description = "SSH credential plugin for cryptid";
                mainProgram = "cryptid-plugin-ssh";
                platforms = lib.platforms.linux;
              };
            }
          );
    };
}
