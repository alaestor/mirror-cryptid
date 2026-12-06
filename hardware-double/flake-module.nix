# The hardware double's own flake-parts module. Imports nothing from cryptid and speaks
# only raw PC/SC, VPCD, and card APDU protocols.
{
  perSystem =
    { pkgs, lib, ... }:
    let
      # Exposed so `checks.unit` (modules/core/checks.nix) can run
      # `tests/test_hardware_double_responder.py`, which imports `hardware-double/responder`.
      responderPython = pkgs.python3.withPackages (ps: [
        ps.cbor2
        ps.cryptography
        pkgs.yubikey-manager
      ]);

      # Only libifdvpcd.so and its reader.conf.d entry are consumed from vsmartcard-vpcd.
      vpcd = pkgs.vsmartcard-vpcd;

      # A reader configuration directory holding only vpcd's entry, so pcscd sees only the virtual reader.
      readerConfDir = pkgs.runCommandLocal "hardware-double-reader-conf" { } ''
        mkdir -p "$out"
        sed 's/^FRIENDLYNAME.*/FRIENDLYNAME "Yubico YubiKey OTP+FIDO+CCID"/' \
          ${vpcd}/etc/reader.conf.d/vpcd > "$out/vpcd"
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
          pkgs.iproute2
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
          pkgs.coreutils
          pkgs.gnugrep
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

      responder = pkgs.runCommandLocal "hardware-double-responder" { } ''
        mkdir -p "$out/lib/python"
        cp -r ${./responder} "$out/lib/python/responder"
      '';

      readerSrc = pkgs.runCommandLocal "hardware-double-reader-src" { } ''
        mkdir -p "$out/lib/python/reader"
        cp ${./reader}/*.py "$out/lib/python/reader/"
      '';

      wrappedReader = pkgs.writeTextFile {
        name = "hardware-double-reader";
        destination = "/bin/hardware-double-reader";
        executable = true;
        text = ''
          #!${lib.getExe responderPython}
          import sys

          sys.path[:0] = ["${responder}/lib/python", "${readerSrc}/lib/python"]
          from reader.client import main

          sys.exit(main(sys.argv[1:]))
        '';
      };

      readerSelfTest = pkgs.writeShellApplication {
        name = "hardware-double-reader-self-test";
        runtimeInputs = [
          pkgs.bash
          pkgs.coreutils
          pkgs.gnugrep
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
      packages.hardware-double-python = responderPython;
      packages.hardware-double-harness = wrappedHarness;
      packages.hardware-double-self-test = wrappedSelfTest;
      packages.hardware-double-responder = responder;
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
