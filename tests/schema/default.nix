# The fixture corpus. A validator with no failing test proves nothing, so every refusal
# schema.md lists has a schema here that must not evaluate.
{
  lib,
  evalSchema,
  plugins,
  backends,
}:
let
  # Composed alongside the real plugins so the corpus can exercise refusals that need a
  # second plugin, and so `type`'s enum visibly follows the composition it was built with.
  # Shared with `checks.schema-diagnostics` (modules/core/checks.nix), which runs the
  # same fixtures through a separate nix-instantiate process to recover the diagnostic
  # text `builtins.tryEval` below discards.
  testPlugins = import ./test-plugins.nix { inherit lib plugins; };

  fixtures =
    directory:
    lib.mapAttrsToList (name: _: {
      inherit name;
      evaluated = builtins.tryEval (
        builtins.deepSeq (evalSchema {
          file = directory + "/${name}";
          plugins = testPlugins;
          inherit backends;
        }) true
      );
    }) (builtins.readDir directory);

  accepted = fixtures ./valid;
  refused = fixtures ./refused;

  wronglyRefused = map (fixture: "valid/${fixture.name} was refused") (
    lib.filter (fixture: !fixture.evaluated.success) accepted
  );

  wronglyAccepted = map (fixture: "refused/${fixture.name} evaluated") (
    lib.filter (fixture: fixture.evaluated.success) refused
  );

  failures = wronglyRefused ++ wronglyAccepted;
in
if failures == [ ] then
  "${toString (lib.length accepted)} accepted, ${toString (lib.length refused)} refused"
else
  throw (
    "schema fixtures disagree:\n" + lib.concatMapStringsSep "\n" (failure: "  - ${failure}") failures
  )
