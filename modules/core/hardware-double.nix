# The entire coupling point between cryptid and the hardware double
# (`hardware-double/`), which lives in its own top-level directory.
{
  config.perSystem =
    {
      pkgs,
      lib,
      config,
      ...
    }:
    let
      simulatedSshAskpass = pkgs.writeShellApplication {
        name = "cryptid-simulated-ssh-askpass";
        text = ''
          printf '%s\n' "''${CRYPTID_SIMULATED_FIDO2_PIN:-123456}"
        '';
      };
    in
    {
      # Shipped plugins can exercise their hardware-capable verbs only in isolation.
      packages.conformance-simulated = pkgs.writeShellApplication {
        name = "conformance-simulated";
        text = ''
          if [ "$#" -eq 0 ]; then
            printf '%s\n' 'usage: conformance-simulated FIXTURE.json [FIXTURE.json...]' >&2
            exit 2
          fi
          workdir=$(mktemp -d)
          trap 'rm -rf "$workdir"' EXIT
          export HOME="$workdir"
          export CRYPTID_CONFORMANCE_TIERS=simulated
          status=0
          for fixture in "$@"; do
            "$HARNESS_RUN" -- "$READER_RUN" -- "$CRYPTID_RUN" conformance "$fixture" || status=1
          done
          exit "$status"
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
              --set CRYPTID_RUN ${lib.getExe config.packages.cryptid} \
              --set SSH_ASKPASS ${lib.getExe simulatedSshAskpass} \
              --set SSH_ASKPASS_REQUIRE force
          '';

      apps.conformance-simulated = {
        type = "app";
        program = "${config.packages.conformance-simulated-wrapped}/bin/conformance-simulated";
        meta.description = ''
          Run one or more conformance fixtures with the `simulated` tier registered,
          inside the hardware double's isolation namespace -- e.g.
          `nix run .#conformance-simulated -- tests/conformance/pgp-landing.json
          tests/conformance/age-landing.json`. `nix flake check` runs all fixtures
          through the same isolated wrapper.
        '';
      };

      # A schema, run for real rather than merely evaluated -- `nix-instantiate --eval`
      packages.schema-simulated = pkgs.writeShellApplication {
        name = "schema-simulated";
        runtimeInputs = lib.unique (
          builtins.attrValues config.cryptid.ceremonyTools
          ++ [
            pkgs.gawk
            pkgs.gnugrep
            pkgs.nix
            pkgs.jq
            pkgs.gnupg
            pkgs.sequoia-sq
            pkgs.openssh
          ]
        );
        text = ''
            double_device="''${CRYPTID_SIMULATION_DOUBLE_DEVICE:-}"
            while [ "$#" -gt 0 ]; do
              case "$1" in
                --device)
                  [ "$#" -ge 2 ] || { printf '%s\n' 'schema-simulated: --device requires a device name' >&2; exit 2; }
                  double_device=$2
                  shift 2
                  ;;
                *)
                  break
                  ;;
              esac
            done
            if [ "$#" -ne 1 ]; then
              printf '%s\n' 'usage: schema-simulated [--device NAME] SCHEMA.nix' >&2
              exit 2
            fi
            schema=$1
            if [ ! -f "$schema" ]; then
              printf 'schema-simulated: %s: not found\n' "$schema" >&2
              exit 2
            fi

          workdir=$(mktemp -d)
          trap 'rm -rf "$workdir"' EXIT
          export HOME="$workdir"
          # The harness maps its caller to root. A local store then tries to chown
          # `/nix/store`, while a daemon store is unavailable inside Nix builds.
          # Evaluation only imports paths already in the package closure.
          export NIX_REMOTE=dummy://
          export NIX_STATE_DIR="$workdir/nix-state"
          export CRYPTID_HOME="$workdir/home"
          unset CRYPTID_SCHEMA
            mkdir -p "$CRYPTID_HOME/schema" "$CRYPTID_HOME/public" "$CRYPTID_HOME/private"

            # Fixtures can declare `luks`, whose `status` insists on a real
            # `/dev/mapper` node. Evaluate the trusted fixture up front and write a
            # self-contained declaration with the simulator's backend and serial.
            nix-instantiate --eval --strict --json \
              --option allow-import-from-derivation false "$(realpath "$schema")" |
              jq \
                --arg useDoubleSerial "''${CRYPTID_SIMULATION_USE_DOUBLE_SERIAL:-}" \
                --arg doubleDevice "$double_device" '
                .vault.provider = "age-tarball" |
                if $useDoubleSerial == "1" and .devices != null then
                  if $doubleDevice != "" then
                    if (.devices | has($doubleDevice)) then
                      .devices[$doubleDevice].serial = "12345678"
                    else
                      error("unknown device: " + $doubleDevice)
                    end
                  elif (.devices | length) == 1 then
                    .devices |= map_values(.serial = "12345678")
                  else
                    error("multi-device schema requires --device NAME (or CRYPTID_SIMULATION_DOUBLE_DEVICE) when rewriting to double serial 12345678")
                  end
                else . end
              ' > "$CRYPTID_HOME/schema/declaration.json"
            echo 'builtins.fromJSON (builtins.readFile ./declaration.json)' > "$CRYPTID_HOME/schema/default.nix"

            # A real vault, not a bare `private/` posing as one: `run_apply` validates
            # the private tree's lineage against the current generation, so the marker
            # has to exist. The passphrase variable below keeps `init`/`adopt`
            # non-interactive; both run inside the namespace below, since `adopt`
            # regenerates `RECOVERY.md` and that asks the card what it holds.
            export CRYPTID_VAULT_PASSPHRASE=simulated

            # `Manifest.declared()`'s own six kinds, in its own order (manifest.py). The
            # batch does not need sorting here: `cascade.scheduled` topologically orders
            # whatever `apply` is handed.
            # shellcheck disable=SC2016
            nix-instantiate --eval --strict --json \
              --argstr file "$CRYPTID_HOME/schema/default.nix" \
              "$CRYPTID_SCHEMA_EVALUATOR" \
              | jq -r '
                  . as $schema
                  | (
                      "credentials", "landings", "groups",
                      "materializations", "deviceSecrets", "outputs"
                    ) as $kind
                  | ($schema[$kind] // {})
                  | keys_unsorted[]
                ' > "$workdir/targets"
            mapfile -t names < "$workdir/targets"

            if [ "''${#names[@]}" -eq 0 ]; then
              printf 'schema-simulated: %s declares no target -- nothing to apply\n' "$schema" >&2
              test -z "''${CRYPTID_SIMULATION_SEED:-}" || exit 1
              exit 0
            fi

            # The ceremony in the order an operator performs it: read the plan, apply it,
            # then ask the two touchless verbs whether it took, then read the runbook as
            # if cryptid were gone. Only `apply` and `proof` hold secrets, and only they
            # need a pty -- cryptid's prompted device secrets and age-plugin-yubikey's PIN
            # UI both insist on one.
            # shellcheck disable=SC2016
            exec "$HARNESS_RUN" -- "$READER_RUN" -- bash -c '
              set -e
              prompted() {
                ${lib.getExe pkgs.expect} ${../../hardware-double/reader/schema-prompted.exp} \
                  ${../../tests/schema/prompt-answers.tcl} "$CRYPTID_HOME/prompt-state.tcl" "$CRYPTID_RUN" "$@"
              }

              "$CRYPTID_RUN" vault init >/dev/null

              if [ -n "''${CRYPTID_SIMULATION_SEED:-}" ]; then
                echo "== seed synthetic migration"
                "$CRYPTID_SIMULATION_SEED"
              fi

              # `adopt` regenerates `RECOVERY.md`, which asks the card what it holds. Its
              # stderr is deliberately not swallowed: a warning here means the runbook
              # could not be written, which is a finding rather than noise.
              echo "== vault adopt"
              "$CRYPTID_RUN" vault adopt --yes >/dev/null

              if [ -n "''${CRYPTID_SIMULATION_PREAPPLY:-}" ]; then
                echo "== preapply recovery"
                read -r -a preapply_targets <<<"$CRYPTID_SIMULATION_PREAPPLY"
                "$CRYPTID_RUN" plan "''${preapply_targets[@]}"
                prompted apply --yes "''${preapply_targets[@]}"
              fi

              echo "== plan"
              "$CRYPTID_RUN" plan "$@"

              echo "== apply"
              prompted apply --yes "$@"

              # Bare, because the point is that the whole schema is clean rather than the
              # targets the rehearsal happens to remember to name.
              echo "== proof"
              prompted -v proof

              echo "== verify"
              "$CRYPTID_RUN" verify

              if [ -n "''${CRYPTID_SIMULATION_CHECK:-}" ]; then
                echo "== check synthetic migration"
                "$CRYPTID_SIMULATION_CHECK"
              fi

              # The runbook stands alone or it is not one. A file that exists
              # but says almost nothing would pass an `-f` test and fail an operator. A
              # line count would only measure how large the schema happened to be, so the
              # gate asks after structure instead: every section, and every credential the
              # rehearsal just applied.
              echo "== recover"
              runbook="$CRYPTID_HOME/RECOVERY.md"
              echo "RECOVERY.md: $(wc -l < "$runbook") lines"
              missing=
              for heading in "# Recovery" "## The container" "## What is inside" \
                "## Put the container away"; do
                grep -qxF "$heading" "$runbook" || missing="$missing section [$heading]"
              done
              for name in "$@"; do
                grep -qF "$name" "$runbook" || missing="$missing credential [$name]"
              done
              if [ -n "$missing" ]; then
                echo "schema-simulated: RECOVERY.md is missing:$missing" >&2
                exit 1
              fi
            ' bash "''${names[@]}"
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
            --set CRYPTID_SCHEMA_EVALUATOR ${config.cryptid.schemaEvaluator}/eval.nix \
            --set SSH_ASKPASS ${lib.getExe simulatedSshAskpass} \
            --set SSH_ASKPASS_REQUIRE force
          '';

      packages.migration-simulated =
        let
          importer = pkgs.writeShellScript "cryptid-synthetic-migration-importer" (
            builtins.readFile ../../helpers/legacy-migration.sh
          );
          seed = pkgs.writeShellScript "cryptid-synthetic-migration-seed" (
            builtins.readFile ../../helpers/seed-synthetic-migration.sh
          );
          check = pkgs.writeShellScript "cryptid-synthetic-migration-check" (
            builtins.readFile ../../helpers/check-synthetic-migration.sh
          );
          syntheticMountpoint = pkgs.writeShellScriptBin "mountpoint" ''
            if [ "''${CRYPTID_SIMULATION_SYNTHETIC:-}" = 1 ] &&
              [ "$1" = -q ] && [ "$2" = -- ] &&
              [ "$3" = "$CRYPTID_HOME/private" ]; then
              exit 0
            fi
            exec ${lib.getExe' pkgs.util-linux "mountpoint"} "$@"
          '';
        in
        pkgs.writeShellApplication {
          name = "migration-simulated";
          runtimeInputs = [
            pkgs.coreutils
            pkgs.jq
            pkgs.nix
          ];
          text = ''
            if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ ! -f "$1" ]; then
              echo 'usage: migration-simulated SCHEMA.nix [PREAPPLY-TARGET]' >&2
              exit 2
            fi
            production=$(realpath -- "$1")
            preapply="''${2:-''${CRYPTID_SIMULATION_PREAPPLY:-}}"
            state_dir=$(mktemp -d)
            trap 'rm -rf "$state_dir"' EXIT
            production_literal=$(printf '%s' "$production" | jq -Rs .)
            scope=$(NIX_REMOTE=dummy:// NIX_STATE_DIR="$state_dir" nix-instantiate --eval --strict --json --expr \
              "let s = import (builtins.toPath $production_literal); in {
                vault = s.vault.provider;
                devices = builtins.mapAttrs (_: d: d.serial) (s.devices or {});
                landings = builtins.mapAttrs (_: builtins.attrNames) (s.landings or {});
                ssh_bg_alg = (s.credentials.\"Alaestor/ssh-resident-bg\".config.algorithm or null);
              }")
            if ! jq -e '
              .vault == "luks"
              and (.devices | length) >= 1
              and ([.devices[]] | all(type == "string" and length > 0))
              and (.landings | length) >= 1
            ' >/dev/null <<<"$scope"; then
              echo 'migration-simulated: expected a luks schema declaring at least one serialized device and landing' >&2
              exit 1
            fi
            if jq -e '.ssh_bg_alg == "ed25519"' >/dev/null <<<"$scope"; then
              export CRYPTID_MIGRATION_IMPORT_SSH_BG=''${CRYPTID_MIGRATION_IMPORT_SSH_BG:-1}
            else
              export CRYPTID_MIGRATION_IMPORT_SSH_BG=''${CRYPTID_MIGRATION_IMPORT_SSH_BG:-0}
            fi
            export CRYPTID_SIMULATION_SYNTHETIC=1
            export CRYPTID_SIMULATION_USE_DOUBLE_SERIAL=1
            export CRYPTID_SIMULATION_SEED=''${CRYPTID_SIMULATION_SEED:-${seed}}
            export CRYPTID_SIMULATION_CHECK=''${CRYPTID_SIMULATION_CHECK:-${check}}
            if [ -n "$preapply" ]; then
              export CRYPTID_SIMULATION_PREAPPLY="$preapply"
            fi
            export CRYPTID_MIGRATION_IMPORTER=''${CRYPTID_MIGRATION_IMPORTER:-${importer}}
            export CRYPTID_MIGRATION_MOUNTPOINT_BIN=${syntheticMountpoint}/bin
            ${lib.getExe' config.packages.schema-simulated-wrapped "schema-simulated"} "$production"
          '';
        };

      apps.migration-simulated = {
        type = "app";
        program = "${lib.getExe config.packages.migration-simulated}";
        meta.description = "Rehearse imported legacy generations on the isolated hardware double.";
      };

      packages.schema-simulated-corpus =
        let
          refusals = import ../../tests/schema/simulated-refusals.nix;
          valid = map (lib.removeSuffix ".nix") (lib.attrNames (builtins.readDir ../../tests/schema/valid));
          unknown = lib.subtractLists valid (lib.attrNames refusals);
          applicable = lib.subtractLists (lib.attrNames refusals) valid;
        in
        assert lib.assertMsg (
          unknown == [ ]
        ) "simulated-refusals.nix entries with no matching valid/ fixture: ${toString unknown}";
        pkgs.writeShellApplication {
          name = "schema-simulated-corpus";
          text = ''
            if [ "$#" -ne 0 ]; then
              printf '%s\n' 'usage: schema-simulated-corpus' >&2
              exit 2
            fi

            status=0
            failed=()
            ${lib.concatMapStringsSep "\n" (fixture: ''
              echo "== ${fixture} =="
              ${lib.getExe' config.packages.schema-simulated-wrapped "schema-simulated"} \
                ${../../tests/schema}/valid/${fixture}.nix || { status=1; failed+=('${fixture}'); }
            '') applicable}
            if [ "$status" -ne 0 ]; then
              printf 'Failed schema fixtures: %s\n' "''${failed[*]}" >&2
            fi
            exit "$status"
          '';
        };

      apps.schema-simulated = {
        type = "app";
        program = "${config.packages.schema-simulated-wrapped}/bin/schema-simulated";
        meta.description = ''
          `apply` every name a schema declares, against a fresh throwaway app home with an
          already-open vault, inside the hardware double's isolation namespace -- e.g.
          `nix run .#schema-simulated -- tests/schema/valid/protocol-v0.1.0.nix`.
          Verification one step past `nix-instantiate --eval`: real plugin dispatch, real
          (simulated) hardware presence checks, and material actually generated and landed
          on the double, against a throwaway app home this run tears down on exit. Also
          exercised as part of `nix flake check` via `checks.schema-simulated`.
        '';
      };

      apps.schema-simulated-corpus = {
        type = "app";
        program = "${lib.getExe config.packages.schema-simulated-corpus}";
        meta.description = ''
          Apply every valid schema fixture expected to work against the hardware double.
          The known exclusions and their reasons are in tests/schema/simulated-refusals.nix.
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
