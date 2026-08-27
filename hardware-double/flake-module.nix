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

      # 06's vpcd wire client (plan/07-hardware-simulation/06-the-virtual-reader.md):
      # stdlib-only Python, same packaging shape as the responder above. Kept as its own
      # source tree on PYTHONPATH alongside the responder rather than merged into it, so
      # `from responder import ...` inside client.py resolves the same way it would for
      # any other consumer of packages.hardware-double-responder.
      readerSrc = pkgs.runCommandLocal "hardware-double-reader-src" { } ''
        mkdir -p "$out/lib/python"
        cp -r ${./reader} "$out/lib/python/reader"
      '';

      wrappedReader =
        pkgs.runCommandLocal "hardware-double-reader-wrapped"
          {
            nativeBuildInputs = [ pkgs.makeWrapper ];
          }
          ''
            makeWrapper ${lib.getExe pkgs.python3} "$out/bin/hardware-double-reader" \
              --set PYTHONPATH "${responder}/lib/python:${readerSrc}/lib/python" \
              --add-flags "-m reader.client"
          '';

      readerSelfTest = pkgs.writeShellApplication {
        name = "hardware-double-reader-self-test";
        runtimeInputs = [
          pkgs.opensc
          pkgs.openpgp-card-tools
          pkgs.yubikey-manager
        ];
        text = builtins.readFile ./reader/self-test.sh;
      };

      wrappedReaderSelfTest =
        pkgs.runCommandLocal "hardware-double-reader-self-test-wrapped"
          {
            nativeBuildInputs = [ pkgs.makeWrapper ];
          }
          ''
            makeWrapper ${lib.getExe readerSelfTest} \
              "$out/bin/hardware-double-reader-self-test" \
              --set HARNESS_RUN ${wrappedHarness}/bin/hardware-double-harness \
              --set READER_RUN ${wrappedReader}/bin/hardware-double-reader
          '';
    in
    {
      packages.hardware-double-harness = wrappedHarness;
      packages.hardware-double-self-test = wrappedSelfTest;
      packages.hardware-double-responder = responder;
      # Opt-in, explicitly non-gating (plan/07-hardware-simulation/06-the-virtual-reader.md
      # task 3): puts the real pinned `oct`/`ykman` behind a real PC/SC virtual reader.
      # Its absence from `checks.unit`/`checks.format` is this deliberate, not an
      # oversight -- see hardware-double-reader-self-test below and the harness's own
      # exit-77-as-recorded-skip precedent in run.sh.
      packages.hardware-double-reader = wrappedReader;
      packages.hardware-double-reader-self-test = wrappedReaderSelfTest;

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

      apps.hardware-double-reader = {
        type = "app";
        program = "${wrappedReader}/bin/hardware-double-reader";
        meta.description = ''
          Connect to vsmartcard-vpcd as the card side and run a command against it.
          Meant to run as the harness's own COMMAND, e.g.
          `hardware-double-harness -- hardware-double-reader -- oct list`.
        '';
      };

      apps.hardware-double-reader-self-test = {
        type = "app";
        program = "${wrappedReaderSelfTest}/bin/hardware-double-reader-self-test";
        meta.description = ''
          Opt-in, non-gating: drives the real pinned oct/ykman against the double's own
          virtual reader inside the isolation namespace. Not part of checks.unit -- its
          absence from CI is a recorded skip (exit 77), not a silent pass.
        '';
      };

      devShells.hardware-double = pkgs.mkShellNoCC {
        packages = [
          wrappedHarness
          wrappedSelfTest
          wrappedReader
          wrappedReaderSelfTest
          pkgs.opensc
          pkgs.openpgp-card-tools
          pkgs.yubikey-manager
        ];
      };
    };
}
