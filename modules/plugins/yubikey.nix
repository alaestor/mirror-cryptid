# The YubiKey device plugin. Unlike `pgp`/`age`/`ssh` (modules/plugins/{pgp,age,ssh}.nix),
{ ... }:
{
  perSystem =
    {
      pkgs,
      lib,
      config,
      ...
    }:
    {
      packages.cryptid-plugin-yubikey = pkgs.python3Packages.buildPythonApplication {
        pname = "cryptid-plugin-yubikey";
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

        # The shared pyproject.toml declares every other script too, since the source
        postInstall = ''
          rm -f "$out/bin/cryptid"
          rm -f "$out/bin/cryptid-plugin-pgp"
          rm -f "$out/bin/cryptid-plugin-age"
          rm -f "$out/bin/cryptid-plugin-ssh"
        '';

        pythonImportsCheck = [ "cryptid.plugin_yubikey" ];

        meta = {
          description = "YubiKey device plugin for cryptid";
          mainProgram = "cryptid-plugin-yubikey";
          platforms = lib.platforms.linux;
        };
      };

      cryptid.device-plugins = [ config.packages.cryptid-plugin-yubikey ];
    };
}
