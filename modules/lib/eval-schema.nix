# Evaluate schemas against the same built-in plugins as the CLI.
{ config, lib, ... }:
let
  plugins = lib.filterAttrs (_: schema: schema != null) (import ../plugins/_registry.nix);
  backends = config.flake.modules.cryptidBackend;
  evalSchema = import ./_schema/eval.nix { inherit lib plugins backends; };
in
{
  flake.lib = {
    inherit evalSchema;
    credentialTypes = lib.attrNames plugins;
    vaultProviders = lib.attrNames backends;

    # The manifest contains public material and structure, never secrets.
    schemaManifestJSON = arguments: builtins.toJSON (evalSchema arguments);
  };
}
