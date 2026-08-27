# The entire coupling point between cryptid and the hardware double
# (hardware-double/). It lives in its own top-level directory, outside
# modules/, precisely so that extracting it later is a folder deletion and
# the removal of this one file's import line -- not a rewrite. See
# plan/07-hardware-simulation/04-the-isolation-harness.md.
{
  config.nucleus.outputsExpression = ''
    inputs:
      inputs.flake-parts.lib.mkFlake { inherit inputs; } {
        imports = [ ./nucleus/flake-module.nix ./hardware-double/flake-module.nix ]
          ++ import ./nucleus/list-modules.nix ./modules;
      }
  '';
}
