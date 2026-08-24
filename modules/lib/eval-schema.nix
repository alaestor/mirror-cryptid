# `evalSchema` as the flake exports it: the evaluator in `_schema/eval.nix`, with the
# composed plugin and backend sets as its defaults.
{ config, lib, ... }:
let
  evalSchema =
    {
      file,
      plugins ? config.flake.modules.cryptidPlugin,
      backends ? config.flake.modules.cryptidBackend,
    }:
    (import ./_schema/eval.nix { inherit lib plugins backends; }) { inherit file; };
in
{
  flake.lib.evalSchema = evalSchema;

  # The manifest is public by design and lands in the store world-readable, so nothing
  # sensitive goes in it: fingerprints, public keys, and structure only.
  flake.lib.schemaManifestJSON = arguments: builtins.toJSON (evalSchema arguments);
}
