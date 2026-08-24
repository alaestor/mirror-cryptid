# Evaluating a schema into the frozen manifest core reads at runtime.
#
# Nix's value here is refusal, not codegen: a schema that should fail has to fail before
# anything touches hardware. The declaration itself is data, so `type` is known before the
# credential is evaluated and selects which plugin's module layers onto the shared base.
{ config, lib, ... }:
let
  pluginContract = import ./_schema/plugin.nix { inherit lib; };

  evalPlugin =
    module:
    (lib.evalModules {
      modules = [
        pluginContract
        module
      ];
    }).config;

  tree = class: if class == "secret" then "private" else "public";

  evalSchema =
    {
      file,
      plugins ? config.flake.modules.cryptidPlugin,
      backends ? config.flake.modules.cryptidBackend,
    }:
    let
      # The schema is data, never a function: a declaration that can compute is a
      # declaration that can hide something. See principles.md on legibility.
      raw = import file;

      composed = lib.mapAttrs (_: evalPlugin) plugins;
      credentialTypes = lib.attrNames composed;
      vaultProviders = lib.attrNames backends;
      devices = lib.attrNames (raw.devices or { });

      credentials = lib.mapAttrs (
        name: declaration:
        let
          plugin = composed.${declaration.type or ""} or null;
        in
        (lib.evalModules {
          specialArgs = { inherit name; };
          modules = [
            (import ./_schema/credential.nix {
              inherit lib credentialTypes devices;
              purposes = if plugin == null then [ ] else plugin.purposes;
            })
            { config = declaration; }
          ]
          ++ lib.optional (plugin != null) plugin.credential;
        }).config
      ) (raw.credentials or { });

      top =
        (lib.evalModules {
          specialArgs = { inherit credentials vaultProviders; };
          modules = [
            ./_schema/schema.nix
            { config = builtins.removeAttrs raw [ "credentials" ]; }
          ]
          ++ map (plugin: plugin.schema) (lib.attrValues composed);
        }).config;

      refusals = lib.filter (assertion: !assertion.assertion) (
        top.assertions ++ lib.concatMap (credential: credential.assertions) (lib.attrValues credentials)
      );

      # An artifact's directory is cryptid's to decide, so it is derived rather than
      # declared: `class` picks the tree and the owning plugin picks the box beneath it.
      # An output belongs with the artifact it transforms.
      artifactType =
        name:
        if credentials ? ${name} then
          credentials.${name}.type
        else if top.groups ? ${name} then
          artifactType (lib.head top.groups.${name}.members)
        else
          artifactType (lib.head top.outputs.${name}.inputs);

      manifest =
        builtins.removeAttrs top [
          "assertions"
          "_module"
        ]
        // {
          credentials = lib.mapAttrs (
            name: credential:
            builtins.removeAttrs credential [
              "assertions"
              "_module"
            ]
            // {
              directory = "${tree credential.class}/${credential.type}";
            }
          ) credentials;

          groups = lib.mapAttrs (
            name: group:
            group
            // {
              path = "${tree group.class}/${artifactType name}/${group.output}";
            }
          ) top.groups;

          outputs = lib.mapAttrs (
            name: output:
            output
            // {
              directory = "${tree output.class}/${artifactType name}";
            }
          ) top.outputs;
        };
    in
    if refusals == [ ] then
      manifest
    else
      throw (
        "the schema was refused:\n"
        + lib.concatMapStringsSep "\n" (refusal: "  - ${refusal.message}") refusals
      );
in
{
  flake.lib.evalSchema = evalSchema;

  # The manifest is public by design and lands in the store world-readable, so nothing
  # sensitive goes in it: fingerprints, public keys, and structure only.
  flake.lib.schemaManifestJSON = arguments: builtins.toJSON (evalSchema arguments);
}
