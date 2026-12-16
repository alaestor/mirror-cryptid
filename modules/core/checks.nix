# Checks beyond the ones flake-parts and nucleus contribute on their own.
top@{ inputs, ... }:
{
  perSystem =
    {
      pkgs,
      lib,
      config,
      ...
    }:
    let
      registry = import ../plugins/_registry.nix;
      plugins = lib.filterAttrs (_: schema: schema != null) registry;
      backends = top.config.flake.modules.cryptidBackend;
    in
    {
      checks.schema-simulated = pkgs.runCommandLocal "check-schema-simulated" { } ''
        ${lib.getExe config.packages.schema-simulated-corpus}
        if CRYPTID_SIMULATED_FIDO2_PIN=000000 \
          ${lib.getExe' config.packages.schema-simulated-wrapped "schema-simulated"} \
          ${../../tests/schema/valid/landing-ssh.nix} > wrong-pin.log 2>&1; then
          echo 'schema-simulated: SSH landing accepted the wrong FIDO2 PIN' >&2
          exit 1
        fi
        cat wrong-pin.log
        grep -Eiq '(incorrect PIN|PIN_INVALID|PIN invalid)' wrong-pin.log || {
          echo 'schema-simulated: negative PIN test failed for an unrelated reason' >&2
          exit 1
        }
        touch $out
      '';

      checks.conformance-simulated = pkgs.runCommandLocal "check-conformance-simulated" { } ''
        ${lib.getExe' config.packages.conformance-simulated-wrapped "conformance-simulated"} \
          ${lib.concatMapStringsSep " \\\n          " (fixture: ../../tests/conformance + "/${fixture}") (
            lib.attrNames (builtins.readDir ../../tests/conformance)
          )}
        touch $out
      '';

      # The toolchain is keyed by the binary name cryptid invokes; verify each resolves on
      # both the composed dev/bundle PATH and packages.cryptid's own wrapped PATH.
      checks.toolchain = pkgs.runCommandLocal "check-toolchain" { } ''
        composed=${
          lib.makeBinPath (lib.unique (lib.attrValues (config.cryptid.tools // config.cryptid.ceremonyTools)))
        }
        wrapped=$(grep -oE "/nix/store/[^:\"\']+/bin" ${lib.getExe config.packages.cryptid} | paste -sd: -)
        status=0
        for tool in ${
          lib.escapeShellArgs (lib.attrNames (config.cryptid.tools // config.cryptid.ceremonyTools))
        }; do
          PATH=$composed command -v "$tool" > /dev/null || {
            printf '%s\n' "not on the composed PATH: $tool" >&2
            status=1
          }
          PATH=$wrapped command -v "$tool" > /dev/null || {
            printf '%s\n' "not on packages.cryptid wrapped PATH: $tool" >&2
            status=1
          }
        done
        (( status == 0 )) || exit 1
        touch $out
      '';

      # `nix flake check` runs `selftest` so bumping `flake.lock` exercises all pinned tools.
      checks.selftest = pkgs.runCommandLocal "check-selftest" { } ''
        ${lib.getExe config.packages.cryptid} selftest | tee $out
      '';

      checks.migration-simulated = pkgs.runCommandLocal "check-migration-simulated" { } ''
        sed 's/pinPolicy = "once";/pinPolicy = "not-a-policy";/' ${../../tests/migration-pq-schema.nix} > invalid.nix
        if ${lib.getExe config.packages.migration-simulated} "$PWD/invalid.nix" >invalid.log 2>&1; then
          echo "invalid migration unexpectedly succeeded" >&2
          exit 1
        fi
        grep -F 'config.pinPolicy' invalid.log || { cat invalid.log >&2; exit 1; }
        set -o pipefail
        ${lib.getExe config.packages.migration-simulated} ${../../tests/migration-pq-schema.nix} | tee ceremony.log
        awk -f ${../../tests/migration-proof.awk} ceremony.log
        touch $out
      '';

      checks.luks = pkgs.testers.runNixOSTest (
        import ../../tests/vm/luks.nix {
          inherit pkgs;
          inherit (config.packages) cryptid;
        }
      );

      checks.migration-vm = pkgs.testers.runNixOSTest (
        import ../../tests/vm/migration.nix {
          inherit pkgs lib;
          inherit (config.packages) cryptid;
          cryptidWithTools = config.packages.cryptid-with-tools;
          hardwareDoubleReader = config.packages.hardware-double-reader;
          inherit (config.cryptid) schemaEvaluator;
        }
      );

      checks.plugin-menus =
        let
          menus =
            first: second:
            (builtins.tryEval (
              (import ../lib/_schema/eval.nix {
                inherit lib backends;
                plugins = plugins // {
                  alpha = first;
                  beta = second;
                };
              })
                { file = ../../tests/schema/valid/full.nix; }
            )).success;
        in
        assert menus { recipes.sample = { }; } {
          mechanisms.sample = { };
        };
        assert !menus { recipes.sample = { }; } { recipes.sample = { }; };
        assert !menus { mechanisms.sample = { }; } { mechanisms.sample = { }; };
        pkgs.runCommandLocal "check-plugin-menus" { } "touch $out";

      checks.plugin-bundle =
        let
          file = ../../tests/schema/valid/full.nix;
          expected = pkgs.writeText "expected-manifest.json" (
            top.config.flake.lib.schemaManifestJSON { inherit file; }
          );
          bin = "${config.packages.cryptid}/bin";
          jq = lib.getExe pkgs.jq;
        in
        pkgs.runCommandLocal "check-plugin-bundle" { } ''
          export HOME=$TMPDIR NIX_STATE_DIR=$TMPDIR/nix-state
          ${lib.getExe' pkgs.nix "nix-instantiate"} --eval --strict --json \
            --argstr file ${file} ${config.cryptid.schemaEvaluator}/eval.nix > manifest.json
          diff -u <(${jq} -S . ${expected}) <(${jq} -S . manifest.json)

          cd ${bin}
          printf '%s\n' cryptid-plugin-* > "$TMPDIR/actual"
          printf '%s\n' ${
            lib.escapeShellArgs (map (name: "cryptid-plugin-${name}") (lib.attrNames registry))
          } \
            > "$TMPDIR/expected"
          diff -u "$TMPDIR/expected" "$TMPDIR/actual"
          while read -r plugin; do
            printf '{}\n' | "./$plugin" describe |
              ${jq} -e '(.contract | type == "number") and (.verbs | index("describe") != null)'
          done < "$TMPDIR/actual"
          touch $out
        '';

      checks.schema =
        let
          corpus = import ../../tests/schema {
            inherit lib plugins backends;
          };
        in
        pkgs.runCommandLocal "check-schema" { } ''
          printf '%s\n' ${lib.escapeShellArg corpus} > $out
        '';

      checks.schema-runtime =
        let
          declaration = ''
            { schemaVersion = 1; vault.provider = "age-tarball"; }
          '';
          singleFile = pkgs.writeText "cryptid-test-schema.nix" declaration;
          storeEscape = pkgs.writeText "cryptid-test-external-import.nix" "import ${singleFile}";
          cryptid = lib.getExe config.packages.cryptid;
        in
        pkgs.runCommandLocal "check-schema-runtime" { } ''
          export HOME=$TMPDIR NIX_STATE_DIR=$TMPDIR/nix-state
          export NIX_REMOTE=unix:///no-nix-daemon
          export NIX_PATH="outside=$PWD/outside"
          mkdir state source outside
          printf '%s\n' '${lib.trim declaration}' > source/fragment.nix
          cp source/fragment.nix outside/fragment.nix
          printf '%s\n' 'import ./fragment.nix' > source/default.nix
          ln -s "$PWD/source" state/schema

          ${cryptid} --home state vault status | grep -F 'age-tarball: no vault'
          CRYPTID_SCHEMA=missing.nix ${cryptid} --home state --schema ${singleFile} vault status |
            grep -F 'age-tarball: no vault'

          refuse() {
            if ${cryptid} --home state --schema "$1" vault status > result 2>&1; then
              echo "schema unexpectedly evaluated: $1" >&2
              exit 1
            fi
            grep -F "$2" result || { cat result >&2; exit 1; }
          }
          ln -s ../outside/fragment.nix source/escape.nix
          printf '%s\n' 'import ./escape.nix' > source/refuse-symlink.nix
          refuse source/refuse-symlink.nix 'forbidden in restricted mode'
          refuse ${storeEscape} 'forbidden in restricted mode'
          printf '%s\n' 'import <outside/fragment.nix>' > source/refuse-nix-path.nix
          refuse source/refuse-nix-path.nix 'was not found in the Nix search path'
          printf '%s\n' 'import (builtins.fetchTarball "https://127.0.0.1:1/denied.tar.gz")' > source/refuse-fetch.nix
          refuse source/refuse-fetch.nix 'forbidden in restricted mode'
          touch $out
        '';

      # `checks.schema` above only proves each `refused/` fixture fails in *some* way;
      # `builtins.tryEval` cannot recover a `throw` message, so check diagnostics explicitly.
      checks.schema-diagnostics =
        let
          diagnostics = import ../../tests/schema/refused-diagnostics.nix;
          schemaHelpers = import ../lib/_schema/helpers.nix { inherit lib; };

          refusedNames = lib.attrNames (builtins.readDir ../../tests/schema/refused);
          undiagnosed = lib.subtractLists (lib.attrNames diagnostics) (
            map (lib.removeSuffix ".nix") refusedNames
          );
          undeclared = lib.subtractLists (map (lib.removeSuffix ".nix") refusedNames) (
            lib.attrNames diagnostics
          );

          evaluator = pkgs.writeText "cryptid-schema-diagnostics.nix" (
            schemaHelpers.mkEvaluatorSource {
              evalPath = "${config.cryptid.schemaEvaluator}/schema/eval.nix";
              nixpkgsLibPath = "${config.cryptid.schemaEvaluator}/nixpkgs-lib";
              pluginExprs = lib.mapAttrs (
                name: _: "${config.cryptid.schemaEvaluator}/plugins/${name}.nix"
              ) plugins;
              backendNames = lib.attrNames backends;
              wrapPlugins = "${../../tests/schema/test-plugins.nix}";
            }
          );
        in
        assert lib.assertMsg (
          undiagnosed == [ ]
        ) "refused/ fixtures missing from refused-diagnostics.nix: ${toString undiagnosed}";
        assert lib.assertMsg (
          undeclared == [ ]
        ) "refused-diagnostics.nix entries with no matching refused/ fixture: ${toString undeclared}";
        pkgs.runCommandLocal "check-schema-diagnostics" { } ''
          export HOME=$TMPDIR
          export NIX_STATE_DIR=$TMPDIR/nix-state
          status=0
          ${lib.concatStrings (
            lib.mapAttrsToList (name: expected: ''
              if message=$(${lib.getExe' pkgs.nix "nix-instantiate"} --eval --strict --argstr file ${../../tests/schema}/refused/${name}.nix ${evaluator} 2>&1 >/dev/null); then
                echo "refused/${name}.nix evaluated instead of being refused" >&2
                status=1
              elif ! grep -qF ${lib.escapeShellArg expected} <<<"$message"; then
                echo "refused/${name}.nix: expected a diagnostic containing ${lib.escapeShellArg expected}, got:" >&2
                echo "$message" >&2
                status=1
              fi
            '') diagnostics
          )}
          (( status == 0 )) || exit 1
          touch $out
        '';

      # The pinned toolchain is on PATH because unit tests drive the real tools directly.
      checks.unit = pkgs.runCommandLocal "check-unit" { } ''
        export PATH=${
          lib.makeBinPath (
            lib.attrValues (config.cryptid.tools // config.cryptid.ceremonyTools) ++ [ pkgs.expect ]
          )
        }:$PATH
        # Evaluate a real manifest with the generated evaluator used at runtime so unit
        # tests exercise the actual manifest shape.
        export CRYPTID_TEST_MANIFEST=$TMPDIR/manifest.json
        export HOME=$TMPDIR
        export NIX_STATE_DIR=$TMPDIR/nix-state
        nix-instantiate --eval --strict --json \
          --argstr file ${../../tests/schema/valid/full.nix} \
          ${config.cryptid.schemaEvaluator}/eval.nix > "$CRYPTID_TEST_MANIFEST"
        export CRYPTID_TEST_DIAGNOSTIC_MANIFEST=$TMPDIR/diagnostic-manifest.json
        nix-instantiate --eval --strict --json \
          --argstr file ${../../tests/schema/valid/metadata-diagnostic.nix} \
          ${config.cryptid.schemaEvaluator}/eval.nix > "$CRYPTID_TEST_DIAGNOSTIC_MANIFEST"
        cd ${inputs.self}
        PYTHONPATH=src ${lib.getExe config.packages.hardware-double-python} -m unittest discover \
          --start-directory tests --top-level-directory tests
        touch $out
      '';

      checks.lint = pkgs.runCommandLocal "check-lint" { } ''
        cd ${inputs.self}
        ${lib.getExe pkgs.ruff} check --no-cache src tests hardware-double
        ${lib.getExe pkgs.shellcheck} helpers/*.sh hardware-double/harness/*.sh hardware-double/reader/*.sh
        touch $out
      '';

      checks.format = pkgs.runCommandLocal "check-format" { } ''
        cp --recursive --no-preserve=mode ${inputs.self} source
        cd source
        export HOME=$PWD
        ${lib.getExe config.formatter} --no-cache --fail-on-change
        touch $out
      '';
    };
}
