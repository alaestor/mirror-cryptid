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

      # The pinned toolchain is on PATH because the age-tarball backend's tests drive the
      # real `age` and `tar` rather than a fake: it needs no privilege, so there is nothing
      # to pretend about. Without this they would skip, silently, forever.
      checks.unit = pkgs.runCommandLocal "check-unit" { } ''
        cd ${inputs.self}
        export PATH=${lib.makeBinPath (lib.attrValues config.cryptid.tools)}:$PATH
        # A real manifest, evaluated by the real evaluator, so the tests resolve names
        # against what the schema actually produces rather than a hand-written echo of it.
        # Nix cannot run inside the sandbox, so it is handed over already evaluated.
        export CRYPTID_TEST_MANIFEST=${
          pkgs.writeText "manifest.json" (
            top.config.flake.lib.schemaManifestJSON { file = ../../tests/schema/valid/full.nix; }
          )
        }
        PYTHONPATH=src ${lib.getExe pkgs.python3} -m unittest discover \
          --start-directory tests --top-level-directory tests 2>&1 | tee $out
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
