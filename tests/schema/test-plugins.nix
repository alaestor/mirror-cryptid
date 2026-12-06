# Test-only plugin stand-ins layered onto the real composed set. Shared between the
# fixture corpus (default.nix) and the process-level diagnostic check
# (modules/core/checks.nix's `checks.schema-diagnostics`), so both exercise refusals that
# need a plugin no first-party package implements.
{ lib, plugins }:
plugins
// {
  signing-only = {
    purposes = [ "signing" ];
    credential =
      { lib, ... }:
      {
        options.algorithm = lib.mkOption { type = lib.types.str; };
      };

    # A minimal stand-in for a hardware plugin, so the `landings` corpus below can
    # exercise landing refusals without waiting on `pgp`/`age`/`ssh` to publish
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

  # A minimal stand-in for PGP's future `certifiedBy`, so `references` has
  # a fixture exercising it without waiting on subkeys to land.
  linking = {
    credentialPayloads = {
      private = "key";
      public = "key.pub";
    };
    landingRecipes = [ "generate-on-card" ];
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
}
