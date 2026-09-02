# The entire coupling point between cryptid and the hardware double
# (hardware-double/). It lives in its own top-level directory, outside
# modules/, precisely so that extracting it later is a folder deletion and
# the removal of this one file's import line -- not a rewrite. See
# plan/07-hardware-simulation/04-the-isolation-harness.md.
{
  config.perSystem =
    {
      pkgs,
      lib,
      config,
      ...
    }:
    {
      # `checks.conformance` (modules/core/checks.nix) never registers `simulated`, so a
      # landing fixture's hardware verbs report `skipped` there -- true, but not the whole
      # answer plan/09-hardware-credentials/08 wants proven. This is that other half: the
      # same fixtures, run for real, inside the double's own isolation namespace, with
      # `CRYPTID_CONFORMANCE_TIERS=simulated` registering the tier `conformance.py`
      # otherwise never reaches for on its own.
      #
      # An app, not a `checks.*` attribute, and deliberately not gating `nix flake check`
      # -- the same call `hardware-double-reader-self-test` already made (needs privileged
      # user namespaces a build sandbox may not grant; exit 77 records that as a skip, not
      # a pass or a failure). `ssh-landing.json` is not run here: this plugin registers no
      # simulated-tier double at all (ADR-0052), so its own `checks.conformance` run
      # already reports everything past `vault-unlocked` `skipped`, honestly, with nothing
      # this would add.
      packages.conformance-simulated = pkgs.writeShellApplication {
        name = "conformance-simulated";
        text = ''
          if [ "$#" -eq 0 ]; then
            printf '%s\n' 'usage: conformance-simulated FIXTURE.json [FIXTURE.json...]' >&2
            exit 2
          fi
          export CRYPTID_CONFORMANCE_TIERS=simulated
          exec "$HARNESS_RUN" -- "$READER_RUN" -- "$CRYPTID_RUN" conformance "$@"
        '';
      };

      packages.conformance-simulated-wrapped =
        pkgs.runCommandLocal "conformance-simulated-wrapped"
          {
            nativeBuildInputs = [ pkgs.makeWrapper ];
          }
          ''
            makeWrapper ${lib.getExe config.packages.conformance-simulated} \
              "$out/bin/conformance-simulated" \
              --set HARNESS_RUN \
                ${lib.getExe' config.packages.hardware-double-harness "hardware-double-harness"} \
              --set READER_RUN \
                ${lib.getExe' config.packages.hardware-double-reader "hardware-double-reader"} \
              --set CRYPTID_RUN ${lib.getExe config.packages.cryptid}
          '';

      apps.conformance-simulated = {
        type = "app";
        program = "${config.packages.conformance-simulated-wrapped}/bin/conformance-simulated";
        meta.description = ''
          Run one or more conformance fixtures with the `simulated` tier registered,
          inside the hardware double's isolation namespace -- e.g.
          `nix run .#conformance-simulated -- tests/conformance/pgp-landing.json
          tests/conformance/age-landing.json`. Opt-in and non-gating, like
          `hardware-double-reader-self-test`; its absence from `checks.conformance` is
          deliberate, not an oversight.
        '';
      };
    };

  config.nucleus.outputsExpression = ''
    inputs:
      inputs.flake-parts.lib.mkFlake { inherit inputs; } {
        imports = [ ./nucleus/flake-module.nix ./hardware-double/flake-module.nix ]
          ++ import ./nucleus/list-modules.nix ./modules;
      }
  '';
}
