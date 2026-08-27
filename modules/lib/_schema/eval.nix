# The schema evaluator, as a plain function rather than a flake output, because it runs
# two ways: from the flake (checks, the schema corpus) and from a file in the store that
# `cryptid` hands to `nix-instantiate` at runtime. Only the composed plugin and backend
# sets are baked into that file — the schema itself is read where it lies, so an operator
# editing it never rebuilds anything.
#
# Nix's value here is refusal, not codegen: a schema that should fail has to fail before
# anything touches hardware. The declaration itself is data, so `type` is known before the
# credential is evaluated and selects which plugin's module layers onto the shared base.
{
  lib,
  plugins,
  backends,
}:
let
  pluginContract = import ./plugin.nix { inherit lib; };

  evalPlugin =
    module:
    (lib.evalModules {
      modules = [
        pluginContract
        module
      ];
    }).config;

  tree = class: if class == "secret" then "private" else "public";
in
{ file }:
let
  # The schema is data, never a function: a declaration that can compute is a
  # declaration that can hide something. See principles.md on legibility.
  raw = import file;

  composed = lib.mapAttrs (_: evalPlugin) plugins;
  credentialTypes = lib.attrNames composed;
  vaultProviders = lib.attrNames backends;
  devices = lib.attrNames (raw.devices or { });
  identities = lib.attrNames (raw.identities or { });

  credentials = lib.mapAttrs (
    name: declaration:
    let
      plugin = composed.${declaration.type or ""} or null;
    in
    (lib.evalModules {
      specialArgs = { inherit name; };
      modules = [
        (import ./credential.nix {
          inherit
            lib
            credentialTypes
            devices
            identities
            ;
          purposes = if plugin == null then [ ] else plugin.purposes;
          pluginCredential = if plugin == null then { } else plugin.credential;
        })
        { config = declaration; }
      ];
    }).config
  ) (raw.credentials or { });

  # A reference's value shape decides its cardinality; the path itself is resolved
  # against the credential's own `config`, where the plugin's options actually live.
  referenceNames =
    value:
    if value == null then
      [ ]
    else if lib.isString value then
      [ value ]
    else if lib.isList value then
      value
    else if lib.isAttrs value then
      lib.attrNames value
    else
      throw "credential reference resolved to a value of unsupported shape: ${toString value}";

  credentialEdges = lib.filterAttrs (_: edges: edges != [ ]) (
    lib.mapAttrs (
      _: credential:
      let
        plugin = composed.${credential.type or ""} or null;
        references = if plugin == null then [ ] else plugin.references;
      in
      lib.concatMap (path: referenceNames (lib.attrByPath path null credential.config)) references
    ) credentials
  );

  # Type name -> the menu of recipes that type's plugin publishes (ADR-0048). Keyed by
  # `type` rather than merged into one flat namespace, so two plugins are free to publish
  # a recipe of the same name without colliding -- a group's assertion below only ever
  # checks a name against the one menu its own members' type resolves to.
  recipes = lib.mapAttrs (_: plugin: plugin.recipes) composed;

  top =
    (lib.evalModules {
      specialArgs = {
        inherit
          credentials
          vaultProviders
          credentialEdges
          recipes
          ;
      };
      modules = [
        ./schema.nix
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
      artifactType (lib.head top.groups.${name}.members).name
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
          # The owning plugin, derived once here rather than by every reader walking
          # members and inputs back to a credential. Named `materializedBy` rather than
          # `type` on purpose (ADR-0042): this is a claim about the work, not about what
          # the group is.
          materializedBy = artifactType name;
          path = "${tree group.class}/${artifactType name}/${group.output}";
        }
      ) top.groups;

      outputs = lib.mapAttrs (
        name: output:
        output
        // {
          type = artifactType name;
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
  )
