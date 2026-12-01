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

      # The toolchain is keyed by the binary name cryptid invokes, which is a claim about
      checks.toolchain = pkgs.runCommandLocal "check-toolchain" { } ''
        composed=${lib.makeBinPath (lib.attrValues (config.cryptid.tools // config.cryptid.ceremonyTools))}
        status=0
        for tool in ${
          lib.escapeShellArgs (lib.attrNames (config.cryptid.tools // config.cryptid.ceremonyTools))
        }; do
          PATH=$composed command -v "$tool" > /dev/null || {
            printf '%s\n' "not on the composed PATH: $tool" >&2
            status=1
          }
        done
        (( status == 0 )) || exit 1
        touch $out
      '';

      # `nix flake check` is the pin-review integration point: bumping flake.lock and not
      checks.selftest = pkgs.runCommandLocal "check-selftest" { } ''
        ${lib.getExe config.packages.cryptid} selftest | tee $out
      '';

      checks.luks = pkgs.testers.runNixOSTest (
        import ../../tests/vm/luks.nix {
          inherit pkgs;
          inherit (config.packages) cryptid;
        }
      );

      checks.plugin-names =
        let
          declarations = (import ./schema.nix { inherit config lib; }).config.perSystem;
          plugin = name: pkgs.hello.overrideAttrs { pname = "cryptid-plugin-${name}"; };
          evaluate =
            official: thirdparty: device:
            let
              evaluated = lib.evalModules {
                modules = [
                  declarations
                  {
                    config.cryptid = {
                      official-plugins = [ (plugin official) ];
                      thirdparty-plugins = [ (plugin thirdparty) ];
                      device-plugins = [ (plugin device) ];
                    };
                  }
                ];
              };
            in
            map (option: (builtins.tryEval (lib.length evaluated.config.cryptid.${option})).success) [
              "pluginPackages"
              "devicePluginPackages"
            ];
          buildName =
            name:
            (builtins.tryEval (
              (top.config.flake.lib.mkCryptidPlugin {
                inherit name;
                module = ../plugins/_schema/age.nix;
              } pkgs.hello).pname
            )).success;
          menus =
            first: second:
            (builtins.tryEval (
              top.config.flake.lib.evalSchema {
                file = ../../tests/schema/valid/full.nix;
                plugins = top.config.flake.modules.cryptidPlugin // {
                  alpha = first;
                  beta = second;
                };
              }
            )).success;
        in
        assert
          evaluate "official" "thirdparty" "device" == [
            true
            true
          ];
        assert
          evaluate "duplicate" "duplicate" "device" == [
            false
            false
          ];
        assert
          evaluate "official" "duplicate" "duplicate" == [
            false
            false
          ];
        assert
          evaluate "official" "bad name" "device" == [
            false
            false
          ];
        assert buildName "sample-plugin2";
        assert !buildName "bad name";
        assert menus { recipes.sample = { }; } {
          mechanisms.sample = { };
        };
        assert !menus { recipes.sample = { }; } { recipes.sample = { }; };
        assert !menus { mechanisms.sample = { }; } { mechanisms.sample = { }; };
        pkgs.runCommandLocal "check-plugin-names" { } "touch $out";

      checks.schema =
        let
          corpus = import ../../tests/schema {
            inherit lib;
            inherit (top.config.flake.lib) evalSchema;
            plugins = top.config.flake.modules.cryptidPlugin;
            backends = top.config.flake.modules.cryptidBackend;
          };
        in
        pkgs.runCommandLocal "check-schema" { } ''
          printf '%s\n' ${lib.escapeShellArg corpus} > $out
        '';

      # `checks.schema` above only proves each `refused/` fixture fails *some* way --
      # `builtins.tryEval` cannot recover a `throw`'s message, so a fixture failing on an
      checks.schema-diagnostics =
        let
          diagnostics = import ../../tests/schema/refused-diagnostics.nix;

          refusedNames = lib.attrNames (builtins.readDir ../../tests/schema/refused);
          undiagnosed = lib.subtractLists (lib.attrNames diagnostics) (
            map (lib.removeSuffix ".nix") refusedNames
          );
          undeclared = lib.subtractLists (map (lib.removeSuffix ".nix") refusedNames) (
            lib.attrNames diagnostics
          );

          nixpkgsLib = pkgs.runCommandLocal "nixpkgs-lib" { } "cp --recursive ${pkgs.path}/lib $out";

          evaluator = pkgs.writeText "cryptid-schema-diagnostics.nix" ''
            { file }:
            (import ${../lib/_schema}/eval.nix {
              lib = import ${nixpkgsLib};
              plugins = import ${../../tests/schema/test-plugins.nix} {
                lib = import ${nixpkgsLib};
                plugins = {
                  ${lib.concatStringsSep "\n              " (
                    lib.mapAttrsToList (
                      name: path: "${lib.strings.escapeNixIdentifier name} = ${path};"
                    ) top.config.cryptid.plugins
                  )}
                };
              };
              backends = builtins.listToAttrs (
                map (name: { inherit name; value = { }; }) [
                  ${lib.concatMapStringsSep " " (name: "\"${name}\"") (
                    lib.attrNames top.config.flake.modules.cryptidBackend
                  )}
                ]
              );
            }) { file = /. + file; }
          '';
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

      # The pinned toolchain is on PATH because the age-tarball backend's tests drive the
      checks.unit = pkgs.runCommandLocal "check-unit" { } ''
        export PATH=${
          lib.makeBinPath (
            lib.attrValues (config.cryptid.tools // config.cryptid.ceremonyTools) ++ [ pkgs.expect ]
          )
        }:$PATH
        # A real manifest, evaluated by the real generated evaluator — the same one
        # `manifest.py` hands to `nix-instantiate` at genuine runtime — so the tests
        export CRYPTID_TEST_MANIFEST=$TMPDIR/manifest.json
        export HOME=$TMPDIR
        export NIX_STATE_DIR=$TMPDIR/nix-state
        nix-instantiate --eval --strict --json \
          --argstr file ${../../tests/schema/valid/full.nix} \
          ${config.cryptid.schemaEvaluator} > "$CRYPTID_TEST_MANIFEST"
        export CRYPTID_TEST_DIAGNOSTIC_MANIFEST=$TMPDIR/diagnostic-manifest.json
        nix-instantiate --eval --strict --json \
          --argstr file ${../../tests/schema/valid/metadata-diagnostic.nix} \
          ${config.cryptid.schemaEvaluator} > "$CRYPTID_TEST_DIAGNOSTIC_MANIFEST"
        cd ${inputs.self}
        PYTHONPATH=src ${lib.getExe config.packages.hardware-double-python} -m unittest discover \
          --start-directory tests --top-level-directory tests
        touch $out
      '';

      checks.lint = pkgs.runCommandLocal "check-lint" { } ''
        cd ${inputs.self}
        ${lib.getExe pkgs.ruff} check --no-cache src tests hardware-double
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
