# The hardware double's own flake-parts module. Imports nothing from cryptid and speaks
# none of its vocabulary -- readers, cards, and APDUs, nothing else. See
# plan/07-hardware-simulation/04-the-isolation-harness.md and
# docs/adr/0063-a-hardware-double-is-isolated-by-namespace-not-by-addressing.md.
#
# Extracting this later is a folder deletion and the one line in
# modules/core/hardware-double.nix that wires it into flake.nix.
{
  perSystem =
    { pkgs, lib, ... }:
    let
      # Only libifdvpcd.so and its reader.conf.d entry are consumed from this
      # derivation; vicc, the Python virtual-ICC framework it also ships, is not a
      # dependency of anything here.
      vpcd = pkgs.vsmartcard-vpcd;

      # A reader configuration directory holding only vpcd's entry, so the pcscd
      # started inside the namespace has no driver capable of speaking to a
      # physical reader even if one were visible.
      readerConfDir = pkgs.runCommandLocal "hardware-double-reader-conf" { } ''
        mkdir -p "$out"
        cp ${vpcd}/etc/reader.conf.d/vpcd "$out/vpcd"
      '';

      # An empty hotplug drop directory, so no CCID driver is loadable.
      emptyDropDir = pkgs.runCommandLocal "hardware-double-empty-dropdir" { } ''
        mkdir -p "$out"
      '';

      isolate = pkgs.writeShellApplication {
        name = "hardware-double-isolate";
        runtimeInputs = [
          pkgs.coreutils
          pkgs.util-linux
          pkgs.pcsclite
        ];
        text = builtins.readFile ./harness/isolate.sh;
      };

      harness = pkgs.writeShellApplication {
        name = "hardware-double-harness";
        runtimeInputs = [
          pkgs.util-linux
        ];
        text = builtins.readFile ./harness/run.sh;
      };

      wrappedHarness =
        pkgs.runCommandLocal "hardware-double-harness-wrapped"
          {
            nativeBuildInputs = [ pkgs.makeWrapper ];
          }
          ''
            makeWrapper ${lib.getExe harness} "$out/bin/hardware-double-harness" \
              --set HARNESS_READER_CONF_DIR ${readerConfDir} \
              --set HARNESS_EMPTY_DROPDIR ${emptyDropDir} \
              --set HARNESS_ISOLATE ${lib.getExe isolate}
          '';

      selfTest = pkgs.writeShellApplication {
        name = "hardware-double-self-test";
        runtimeInputs = [
          pkgs.opensc
        ];
        text = builtins.readFile ./harness/self-test.sh;
      };

      wrappedSelfTest =
        pkgs.runCommandLocal "hardware-double-self-test-wrapped"
          {
            nativeBuildInputs = [ pkgs.makeWrapper ];
          }
          ''
            makeWrapper ${lib.getExe selfTest} "$out/bin/hardware-double-self-test" \
              --set HARNESS_RUN ${wrappedHarness}/bin/hardware-double-harness
          '';

      # 05's APDU responder (plan/07-hardware-simulation/05-the-applet-responder.md):
      # pure stdlib-only Python, no build system, so a plain copy into an importable
      # source tree is all this package needs to be. 06's virtual reader is the first
      # consumer, by putting this on its PYTHONPATH; today, nothing does, and this
      # output exists so that's a package reference rather than a relative-path reach
      # into a sibling directory when it lands.
      responder = pkgs.runCommandLocal "hardware-double-responder" { } ''
        mkdir -p "$out/lib/python"
        cp -r ${./responder} "$out/lib/python/responder"
      '';
    in
    {
      packages.hardware-double-harness = wrappedHarness;
      packages.hardware-double-self-test = wrappedSelfTest;
      packages.hardware-double-responder = responder;

      apps.hardware-double-harness = {
        type = "app";
        program = "${wrappedHarness}/bin/hardware-double-harness";
        meta.description = "Run a command inside tier two's isolation namespace.";
      };

      apps.hardware-double-self-test = {
        type = "app";
        program = "${wrappedSelfTest}/bin/hardware-double-self-test";
        meta.description = "Prove the isolation harness rather than assert it.";
      };

      devShells.hardware-double = pkgs.mkShellNoCC {
        packages = [
          wrappedHarness
          wrappedSelfTest
          pkgs.opensc
        ];
      };
    };
}
