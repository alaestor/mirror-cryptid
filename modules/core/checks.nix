# Checks beyond the ones flake-parts and nucleus contribute on their own. `cryptid
# selftest` joins this file in 02-selftest.
{ inputs, ... }:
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

      checks.format = pkgs.runCommandLocal "check-format" { } ''
        cp --recursive --no-preserve=mode ${inputs.self} source
        cd source
        export HOME=$PWD
        ${lib.getExe config.formatter} --no-cache --fail-on-change
        touch $out
      '';
    };
}
