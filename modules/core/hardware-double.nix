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

      # A schema, run for real rather than merely evaluated -- `nix-instantiate --eval`
      # proves the schema is well-typed Nix, never that `plan` can actually resolve and
      # dispatch every name it declares against a plugin. This composes the same double
      # `conformance-simulated` does, `plan` in place of `conformance`, across every
      # declared name rather than one fixture at a time.
      #
      # `plan` only: non-mutating, so it needs no vault (no passphrase to script) and
      # destroys nothing even on a schema this isolation namespace shares no state with.
      # `apply` and everything past it stay
      # [[plan/14-v0-1-0-acceptance/02-live-fire-on-real-hardware]]'s own, deliberately
      # manual and on real hardware -- this is the safe half-step below it, not a
      # replacement for it.
      #
      # The app home is a fresh `mktemp -d`, torn down on exit: SCHEMA.nix is copied in as
      # its `schema/default.nix` rather than pointed at in place, so nothing this runs can
      # ever resolve `--home`/`$CRYPTID_HOME` back to the operator's real one.
      packages.schema-simulated = pkgs.writeShellApplication {
        name = "schema-simulated";
        runtimeInputs = [
          pkgs.nix
          pkgs.jq
        ];
        text = ''
          if [ "$#" -ne 1 ]; then
            printf '%s\n' 'usage: schema-simulated SCHEMA.nix' >&2
            exit 2
          fi
          schema=$1
          if [ ! -f "$schema" ]; then
            printf 'schema-simulated: %s: not found\n' "$schema" >&2
            exit 2
          fi

          workdir=$(mktemp -d)
          trap 'rm -rf "$workdir"' EXIT
          export CRYPTID_HOME="$workdir/home"
          mkdir -p "$CRYPTID_HOME/schema" "$CRYPTID_HOME/public"
          cp "$schema" "$CRYPTID_HOME/schema/default.nix"

          # The same six kinds `Manifest.declared()` (src/cryptid/manifest.py) walks --
          # this reads the evaluator's own JSON rather than re-deriving that list, so it
          # can never drift from what `plan` itself resolves through.
          names=$(
            nix-instantiate --eval --strict --json \
              --argstr file "$CRYPTID_HOME/schema/default.nix" \
              "$CRYPTID_SCHEMA_EVALUATOR" \
              | jq -r '
                  [.credentials, .landings, .groups, .materializations, .deviceSecrets, .outputs]
                  | map(keys) | add // [] | .[]
                '
          )

          if [ -z "$names" ]; then
            printf 'schema-simulated: %s declares no target -- nothing to plan\n' "$schema" >&2
            exit 0
          fi

          # shellcheck disable=SC2086
          exec "$HARNESS_RUN" -- "$READER_RUN" -- "$CRYPTID_RUN" plan $names
        '';
      };

      packages.schema-simulated-wrapped =
        pkgs.runCommandLocal "schema-simulated-wrapped"
          {
            nativeBuildInputs = [ pkgs.makeWrapper ];
          }
          ''
            makeWrapper ${lib.getExe config.packages.schema-simulated} \
              "$out/bin/schema-simulated" \
              --set HARNESS_RUN \
                ${lib.getExe' config.packages.hardware-double-harness "hardware-double-harness"} \
              --set READER_RUN \
                ${lib.getExe' config.packages.hardware-double-reader "hardware-double-reader"} \
              --set CRYPTID_RUN ${lib.getExe config.packages.cryptid} \
              --set CRYPTID_SCHEMA_EVALUATOR ${config.cryptid.schemaEvaluator}
          '';

      apps.schema-simulated = {
        type = "app";
        program = "${config.packages.schema-simulated-wrapped}/bin/schema-simulated";
        meta.description = ''
          `plan` every name a schema declares, against a fresh throwaway app home, inside
          the hardware double's isolation namespace -- e.g. `nix run .#schema-simulated --
          tests/schema/valid/protocol-v0.1.0.nix`. Verification one step past
          `nix-instantiate --eval`: real plugin dispatch, real (simulated) hardware
          presence checks, and nothing mutated. Opt-in and non-gating, like
          `conformance-simulated`.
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
