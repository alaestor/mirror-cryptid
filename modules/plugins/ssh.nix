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

              dependencies = [ pkgs.yubikey-manager ];

              # The shared pyproject.toml declares every script; export only this plugin.
              postInstall = ''
                rm -f "$out/bin/cryptid"
                rm -f "$out/bin/cryptid-plugin-age"
                rm -f "$out/bin/cryptid-plugin-pgp"
                rm -f "$out/bin/cryptid-plugin-yubikey"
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
