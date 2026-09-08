# The entire coupling point between cryptid and the hardware double
# (hardware-double/). It lives in its own top-level directory, outside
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
      packages.conformance-simulated = pkgs.writeShellApplication {
        name = "conformance-simulated";
        text = ''
          if [ "$#" -eq 0 ]; then
            printf '%s\n' 'usage: conformance-simulated FIXTURE.json [FIXTURE.json...]' >&2
            exit 2
          fi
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
      packages.schema-simulated = pkgs.writeShellApplication {
        name = "schema-simulated";
        runtimeInputs = [
          pkgs.nix
          pkgs.jq
          pkgs.python3
          # `devices-provisioned.nix` and `protocol-v0.1.0.nix` both declare a real PIN
          pkgs.diceware
          # `protocol-v0.1.0.nix`'s PIV `management-key` producer -- its own constraint
          # (`PIN_CONSTRAINTS`, plugin_yubikey/constants.py) is 24 bytes hex-encoded, a
          pkgs.openssl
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
                mkdir -p "$CRYPTID_HOME/schema" "$CRYPTID_HOME/public" "$CRYPTID_HOME/private"
                cp "$schema" "$CRYPTID_HOME/schema/original.nix"

                # `private/` above is `mkdir`'d, never `cryptid vault init`/`open`'d: an
            printf '%s\n' \
              'let' \
              '  original = import ./original.nix;' \
              'in' \
              'original // { vault = original.vault // { provider = "age-tarball"; }; }' \
              > "$CRYPTID_HOME/schema/default.nix"

                # The same six kinds `Manifest.declared()` (src/cryptid/manifest.py) walks, but
                names=$(
                  nix-instantiate --eval --strict --json \
                    --argstr file "$CRYPTID_HOME/schema/default.nix" \
                    "$CRYPTID_SCHEMA_EVALUATOR" \
                    | python3 -c '
                        import json, sys

                        schema = json.load(sys.stdin)

                        def topo_sorted_credentials(credentials, landed):
                            remaining = {
                                name: entry
                                for name, entry in credentials.items()
                                if not (entry.get("exposure") == "hardware" and name in landed)
                            }
                            emitted = []
                            seen = set()
                            while remaining:
                                progressed = False
                                for name, entry in list(remaining.items()):
                                    needs = (entry.get("config") or {}).get("certifiedBy")
                                    if needs is None or needs in seen:
                                        emitted.append(name)
                                        seen.add(name)
                                        del remaining[name]
                                        progressed = True
                                if not progressed:
                                    # A real cycle, or a `certifiedBy` naming something outside
                                    # `credentials` entirely -- either way, not something this loop
                                    emitted.extend(remaining.keys())
                                    break
                            return emitted

                        landings = schema.get("landings") or {}
                        # Flattened `credential/device` (manifest.py, "landings is likewise
                        landed = {name.rsplit("/", 1)[0] for name in landings}

                        names = []
                        names.extend(
                            topo_sorted_credentials(schema.get("credentials") or {}, landed)
                        )
                        for kind in ("deviceSecrets", "landings", "groups", "materializations", "outputs"):
                            names.extend((schema.get(kind) or {}).keys())
                        print("\n".join(names))
                      '
                )

                if [ -z "$names" ]; then
                  printf 'schema-simulated: %s declares no target -- nothing to apply\n' "$schema" >&2
                  exit 0
                fi

                # One name per `apply`, not one `apply` given every name: `apply` plans every
              # The stdin scheme described above could not reach age-plugin-yubikey's
              # `/dev/tty` prompt. Expect now gives each apply a pty and answers both
                exec "$HARNESS_RUN" -- "$READER_RUN" -- bash -c '
                  set -e
            ${lib.getExe pkgs.expect} ${../../hardware-double/reader/schema-apply.exp} \
              "$CRYPTID_RUN" "$@" "123456"
          ' bash $names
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
          `apply` every name a schema declares, against a fresh throwaway app home with an
          already-open vault, inside the hardware double's isolation namespace -- e.g.
          `nix run .#schema-simulated -- tests/schema/valid/protocol-v0.1.0.nix`.
          Verification one step past `nix-instantiate --eval`: real plugin dispatch, real
          (simulated) hardware presence checks, and material actually generated and landed
          on the double, against a throwaway app home this run tears down on exit. Opt-in
          and non-gating, like `conformance-simulated`.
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
