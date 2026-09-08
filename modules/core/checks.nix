# Checks beyond the ones flake-parts and nucleus contribute on their own. `cryptid
# selftest` joins this file in 02-selftest.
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
      # The toolchain is keyed by the binary name cryptid invokes, which is a claim about
      # the packages it maps to. Asserting it here means a renamed or dropped upstream
      # binary fails the flake rather than an operation mid-rotation.
      checks.toolchain = pkgs.runCommandLocal "check-toolchain" { } ''
        composed=${lib.makeBinPath (lib.attrValues config.cryptid.tools)}
        status=0
        for tool in ${lib.escapeShellArgs (lib.attrNames config.cryptid.tools)}; do
          PATH=$composed command -v "$tool" > /dev/null || {
            printf '%s\n' "not on the composed PATH: $tool" >&2
            status=1
          }
        done
        (( status == 0 )) || exit 1
        touch $out
      '';

      # `nix flake check` is the pin-review integration point: bumping flake.lock and not
      # running this is the failure mode selftest exists to prevent (ADR-0018). Hardware
      # checks report unreachable in the sandbox, which is the correct result.
      checks.selftest = pkgs.runCommandLocal "check-selftest" { } ''
        ${lib.getExe config.packages.cryptid} selftest | tee $out
      '';

      # `cryptid conformance` against each first-party plugin's own fixture (plan/06/10):
      # the fake tier only -- no tier is registered here (`CRYPTID_CONFORMANCE_TIERS` is
      # unset, `conformance.py`), so a verb whose ceiling exceeds `vault-unlocked` is
      # ineligible and the harness reports it `skipped`, which is not a failure -- only
      # `nonconformant` is. `checks.conformance-simulated`
      # (modules/core/hardware-double.nix) is where pgp/age's landing fixtures actually
      # run their hardware verbs, against the double, opt-in and non-gating the same way
      # `hardware-double-reader-self-test` is.
      #
      # Each plugin's *credential* fixture and its *landing* fixture are both run
      # (plan/09-hardware-credentials/08): the same plugin executable answers for two
      # different target shapes, and a landing's `describe` ceiling reaches past
      # `vault-unlocked` in ways a lone credential's never does (`pin`/`card-present` for
      # pgp/age, `touch` for ssh's `apply`) -- worth asserting each fixture actually
      # exercises its own shape rather than only ever the credential one.
      # `config.packages.cryptid`'s own wrapper already prefixes `$PATH` with both the
      # pinned toolchain and every composed plugin package (modules/core/package.nix), so
      # nothing more needs composing here to reach the real `cryptid-plugin-{pgp,age,ssh}`.
      checks.conformance = pkgs.runCommandLocal "check-conformance" { } ''
        status=0
        for fixture in pgp pgp-landing pgp-revoke age age-landing age-encrypt ssh ssh-landing; do
          echo "== $fixture =="
          ${lib.getExe config.packages.cryptid} conformance \
            ${../../tests/conformance}/"$fixture".json || status=1
        done
        (( status == 0 )) || exit 1
        touch $out
      '';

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
      # unrelated syntax error or regression would still pass it. This check re-evaluates
      # every fixture in `tests/schema/refused-diagnostics.nix` as its own nix-instantiate
      # process, the only way to read the actual diagnostic, and requires it contain the
      # expected substring. The generated evaluator mirrors `package.nix`'s real one, with
      # `tests/schema/test-plugins.nix` layered on so `checks.schema`'s corpus and this
      # check exercise identically-composed plugins.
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
              if message=$(${lib.getExe' pkgs.nix "nix-instantiate"} --eval --strict --argstr file ${../../tests/schema/refused}/${name}.nix ${evaluator} 2>&1 >/dev/null); then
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
      # real `age` and `tar` rather than a fake: it needs no privilege, so there is nothing
      # to pretend about. Without this they would skip, silently, forever.
      checks.unit = pkgs.runCommandLocal "check-unit" { } ''
        export PATH=${lib.makeBinPath (lib.attrValues config.cryptid.tools)}:$PATH
        # A real manifest, evaluated by the real generated evaluator — the same one
        # `manifest.py` hands to `nix-instantiate` at genuine runtime — so the tests
        # resolve names against what the schema actually produces rather than a
        # hand-written echo of it, and the composed plugin set is an ordinary build
        # dependency of this check instead of something flake evaluation has to force
        # (ADR-0041).
        export CRYPTID_TEST_MANIFEST=$TMPDIR/manifest.json
        # nix-instantiate wants a writable state directory to run at all, even for a
        # pure --eval, and the sandbox's real /nix/var/nix isn't ours to write to.
        export HOME=$TMPDIR
        export NIX_STATE_DIR=$TMPDIR/nix-state
        nix-instantiate --eval --strict --json \
          --argstr file ${../../tests/schema/valid/full.nix} \
          ${config.cryptid.schemaEvaluator} > "$CRYPTID_TEST_MANIFEST"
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
