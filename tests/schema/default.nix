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
  testPlugins = plugins // {
    signing-only = {
      purposes = [ "signing" ];
      credential =
        { lib, ... }:
        {
          options.algorithm = lib.mkOption { type = lib.types.str; };
        };

      # A minimal stand-in for a hardware plugin, so the `landings` corpus below can
      # exercise ADR-0064/0065's refusals without waiting on `pgp`/`age`/`ssh` to publish
      # their own (segment 09's plugin tasks).
      landingRecipes = [
        "generate-on-card"
        "copy-to-card"
      ];
      landing =
        { lib, ... }:
        {
          options.slot = lib.mkOption {
            type = lib.types.str;
            default = "1";
          };
        };
    };

    # A minimal stand-in for PGP's future `certifiedBy`, so `references` (ADR-0040) has
    # a fixture exercising it without waiting on subkeys to land.
    linking = {
      purposes = [ "signing" ];
      references = [ [ "next" ] ];
      credential =
        { lib, ... }:
        {
          options.next = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
          };
        };
    };
  };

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
