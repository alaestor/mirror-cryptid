# The `qrencode` mechanism plugin. Registered the same dual way `pgp.nix`/`age.nix`/
# `ssh.nix` are (ADR-0041's known wart): `cryptid.plugins.qrencode` is the pure-eval
# devtool registration `checks.schema`'s fixture corpus and `flake.lib.evalSchema` read;
# `packages.cryptid-plugin-qrencode` is the composed runtime package `mkCryptidPlugin`
# wraps around the same schema module.
#
# Unlike `pgp`/`age`/`ssh`, there is no first-party implementation yet -- the mechanism is
# published (plan/12-sealing-host-material's task 01) so fixtures naming it evaluate, but
# nothing dispatches to it. The package built here is a stub: present on `$PATH` under the
# name convention `mkCryptidPlugin` requires, refusing outright if anything ever invokes
# it, so a schema that reaches this plugin at runtime fails loudly rather than silently.
top@{ ... }:
{
  cryptid.plugins.qrencode = ./_schema/qrencode.nix;

  perSystem =
    { pkgs, lib, ... }:
    {
      packages.cryptid-plugin-qrencode =
        top.config.flake.lib.mkCryptidPlugin
          {
            name = "qrencode";
            module = ./_schema/qrencode.nix;
          }
          (
            # `writeShellScriptBin` builds outside the phase-based `mkDerivation`
            # `mkCryptidPlugin`'s `postInstall` needs to run, so this is spelled out by
            # hand instead: the same shape, but with an install phase to attach to.
            pkgs.stdenvNoCC.mkDerivation {
              pname = "cryptid-plugin-qrencode";
              version = "0.0.0";
              dontUnpack = true;
              # Left as `postInstall`, not `installPhase`, so `mkCryptidPlugin`'s own
              # `postInstall` -- appended via `overrideAttrs`, and relying on the default
              # install phase's `runHook postInstall` -- still runs.
              postInstall = ''
                mkdir -p "$out/bin"
                cat > "$out/bin/cryptid-plugin-qrencode" <<'SCRIPT'
                #!${pkgs.runtimeShell}
                echo "cryptid-plugin-qrencode: the qrencode mechanism is published but not yet implemented (plan/12-sealing-host-material)" >&2
                exit 1
                SCRIPT
                chmod +x "$out/bin/cryptid-plugin-qrencode"
              '';
            }
          );
    };
}
