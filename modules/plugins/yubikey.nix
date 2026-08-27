# The YubiKey device plugin. Unlike `pgp`/`age`/`ssh` (modules/plugins/{pgp,age,ssh}.nix),
# this is not registered under `cryptid.plugins` and is not built with `mkCryptidPlugin`:
# both of those exist to compose a schema module into the credential `type` enum
# (ADR-0022/ADR-0041), and a device plugin is not a credential type -- `devices`,
# `deviceSecrets`, and `materializations` are schema core already owns
# (modules/lib/_schema/schema.nix), not something this package publishes. It is
# registered under `cryptid.device-plugins` instead (modules/core/schema.nix), which puts
# its executable on the same composed `$PATH` a credential plugin's occupies (ADR-0021)
# without composing anything into the schema evaluator.
#
# First-party plugins are Python in the same tree as core (ADR-0020), but this cannot ship
# as an entry point of the `cryptid` derivation itself: its `pname` has to be
# `cryptid-plugin-yubikey`, not `cryptid`, for the `$PATH` convention core relies on. It
# shares the source tree and language with core (ADR-0020 binds those, not the derivation)
# but builds as its own package.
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

        # Core is standard library only (ADR-0020); so is a first-party plugin.
        dependencies = [ ];

        # The shared pyproject.toml declares every other script too, since the source
        # tree is shared; those entry points belong to their own packages, not this one.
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
