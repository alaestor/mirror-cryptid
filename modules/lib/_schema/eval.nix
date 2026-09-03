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
            identities
            ;
          purposes = if plugin == null then [ ] else plugin.purposes;
          pluginCredential = if plugin == null then { } else plugin.credential;
        })
        { config = declaration; }
      ];
    }).config
  ) (raw.credentials or { });

  # `landings.<credential>.<device>`, evaluated the same way `credentials` is and for the
  # same reason: which plugin's `landing` module applies is only known once the
  # credential's own `type` has been read, which is a level of indirection the module
  # system's own `imports` cannot express (ADR-0064, ADR-0037). An undeclared credential
  # resolves no plugin, so its landings validate against the empty module -- the "names a
  # declared credential" refusal below is what actually catches that, not this lookup.
  landingsByCredential = lib.mapAttrs (
    credentialName: perDevice:
    let
      plugin =
        if credentials ? ${credentialName} then
          composed.${credentials.${credentialName}.type} or null
        else
          null;
    in
    lib.mapAttrs (
      _deviceName: declaration:
      (lib.evalModules {
        modules = [
          (import ./landing.nix {
            inherit lib;
            pluginLanding = if plugin == null then { } else plugin.landing;
          })
          { config = declaration; }
        ];
      }).config
    ) perDevice
  ) (raw.landings or { });

  # Credential type -> the recipe names that type's plugin publishes for a landing
  # (ADR-0065), the landing-specific counterpart of `recipes` below.
  landingRecipes = lib.mapAttrs (_: plugin: plugin.landingRecipes) composed;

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

  # Type name -> the menu of mechanisms that type's plugin publishes (ADR-0078), the
  # `outputs.<name>.mechanism` counterpart of `recipes` above. Keyed the same way and for
  # the same reason -- schema.nix's own lookup searches across every plugin's menu rather
  # than by key, since an output has no owner type to key by.
  mechanisms = lib.mapAttrs (_: plugin: plugin.mechanisms) composed;

  top =
    (lib.evalModules {
      specialArgs = {
        inherit
          credentials
          vaultProviders
          credentialEdges
          recipes
          mechanisms
          landingsByCredential
          landingRecipes
          ;
        rawDevices = raw.devices or { };
      };
      modules = [
        ./schema.nix
        {
          config = builtins.removeAttrs raw [
            "credentials"
            "landings"
          ];
        }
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

  # Wholly derived, never declared (docs/plugins.md#device-secrets): a device names no
  # `materializedBy` and no per-applet secret list, only `provision.<applet>` blocks, and
  # cryptid reads those the same way it already reads a group's members to find its own
  # materializer.
  provisionedDevices = lib.filterAttrs (_: device: device.provision != { }) top.devices;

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

      # `landings.<credential>.<device>`, flattened to one target per pair, named
      # `<credential>/<device>` -- a slash-joined name resolves through
      # `home.artifact_name` exactly as a credential's own does, which is what lets a
      # landing's artifacts land at `<class>/<type>/<credential>/<device>/<generation>/`
      # with no path logic of its own (ADR-0064). This is still the one name `plan`,
      # `apply`, `probe`, and `proof` dispatch through -- ADR-0081 splits how the two
      # sides are *addressed* by `path`, not this recipe-bearing name itself.
      #
      # `artifacts.secret`/`artifacts.public` (ADR-0081) is what `path` resolves a
      # trailing `.secret`/`.public` on this same name into (`Manifest.resolve`): each
      # carries its own `class`, exactly as a credential's, a group's, or an output's own
      # flattened entry already does, so `path` needs no landing-specific case to answer
      # for either side. `landingHasSecret` is the owning plugin's own answer to whether a
      # `secret`-class side exists at all (`oct` keeps no keyring, so `pgp` has none) --
      # core reads that fact rather than special-casing a plugin by name (ADR-0012).
      landings = lib.listToAttrs (
        lib.concatLists (
          lib.mapAttrsToList (
            credentialName: perDevice:
            let
              hasSecret = composed.${credentials.${credentialName}.type}.landingHasSecret;
            in
            lib.mapAttrsToList (deviceName: landing: {
              name = "${credentialName}/${deviceName}";
              value = landing // {
                type = credentials.${credentialName}.type;
                credential = credentialName;
                device = deviceName;
                # Carried for the same reason `deviceSecrets.serial` is (ADR-0059): the
                # plugin scopes every invocation to one physical token and never learns
                # the shape of `devices.<name>` to look this back up itself. `null` when
                # undeclared, the same as there.
                serial = top.devices.${deviceName}.serial;
                artifacts =
                  (lib.optionalAttrs hasSecret {
                    secret = {
                      class = "secret";
                    };
                  })
                  // {
                    public = {
                      class = "public";
                    };
                  };
              };
            }) perDevice
          ) landingsByCredential
        )
      );

      # There is exactly one device plugin, so `type`/`materializedBy` below is the
      # literal "yubikey" rather than something derived from an enum the way a
      # credential's or a group's is.

      # One target per provisioned applet -- a device secret (ADR-0057), scoped and
      # versioned independently of its sibling applets on the same token.
      deviceSecrets = lib.listToAttrs (
        lib.concatLists (
          lib.mapAttrsToList (
            name: device:
            lib.mapAttrsToList (applet: settings: {
              name = "${name}.${applet}";
              value = {
                type = "yubikey";
                class = "secret";
                device = name;
                applet = applet;
                path = "private/yubikey/${name}/${applet}";
                # Carried the same way `pins` is, and for the same reason (ADR-0059):
                # the plugin scopes every invocation it makes to one physical token, and
                # it never learns the shape of `devices.<name>` to look this back up
                # itself. `null` when undeclared -- the plugin's own job to refuse an
                # unscoped operation, not this evaluator's to invent a value for.
                serial = device.serial;
                # The producers, carried on the target rather than left for a reader to
                # walk `devices.<name>.provision.<applet>` back to (ADR-0059). Core
                # resolves a `pin:` requirement against a resolved target's attributes
                # like it does everything else, and never learns the shape of a device
                # declaration to do it.
                pins = settings.pins;
              };
            }) device.provision
          ) provisionedDevices
        )
      );

      # The one merged, operator-facing file per token (ADR-0058), an ordinary
      # materialization exactly like a group's, whose members are the applets that
      # device's own `provision` names rather than anything an operator writes here.
      materializations = lib.mapAttrs (name: device: {
        materializedBy = "yubikey";
        class = "secret";
        members = lib.attrNames device.provision;
        output = "${name}.env";
        path = "private/yubikey/${name}.env";
        # See `deviceSecrets.serial` above -- carried for the same reason, even though
        # the materialization itself never touches the token; a member device secret's
        # `apply` is what actually needs it.
        serial = device.serial;
      }) provisionedDevices;
    };
in
if refusals == [ ] then
  manifest
else
  throw (
    "the schema was refused:\n"
    + lib.concatMapStringsSep "\n" (refusal: "  - ${refusal.message}") refusals
  )
