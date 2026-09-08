# The `qrencode` mechanism plugin. Registered the same dual way `pgp.nix`/`age.nix`/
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
            pkgs.stdenvNoCC.mkDerivation {
              pname = "cryptid-plugin-qrencode";
              version = "0.0.0";
              dontUnpack = true;
              # Left as `postInstall`, not `installPhase`, so `mkCryptidPlugin`'s own
              # `postInstall` -- appended via `overrideAttrs`, and relying on the default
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
