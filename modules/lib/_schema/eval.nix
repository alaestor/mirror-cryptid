# The schema evaluator, as a plain function rather than a flake output, because it runs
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
  credentialOf =
    name:
    if lib.hasSuffix ".private" name then
      lib.removeSuffix ".private" name
    else
      lib.removeSuffix ".public" name;

  # Ordered by how much of the world can reach the secret material.
  exposureRank = {
    offline = 0;
    hardware = 1;
    host-resident = 2;
  };
in
{ file }:
let
  # The schema is data, never a function: a declaration that can compute is a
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

  generatedOnCard =
    name:
    lib.any (landing: landing.recipe == "generate-on-card") (
      lib.attrValues (landingsByCredential.${name} or { })
    );

  # Credential type -> the recipe names that type's plugin publishes for a landing
  landingRecipes = lib.mapAttrs (_: plugin: plugin.landingRecipes) composed;

  # A reference's value shape decides its cardinality; the path itself is resolved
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

  # Groups and outputs reference these menus by bare name. Check ownership
  # before evaluating a declaration so two modules cannot silently merge.
  recipes = lib.mapAttrs (_: plugin: plugin.recipes) composed;
  mechanisms = lib.mapAttrs (_: plugin: plugin.mechanisms) composed;

  menuCollisions =
    kind: menus:
    let
      claims = lib.concatLists (
        lib.mapAttrsToList (plugin: menu: map (name: { inherit plugin name; }) (lib.attrNames menu)) menus
      );
      owners = lib.groupBy (claim: claim.name) claims;
      collisions = lib.filterAttrs (_: entries: lib.length entries > 1) owners;
    in
    lib.mapAttrsToList (
      name: entries:
      "${kind} '${name}' is published by multiple plugins: ${
        lib.concatMapStringsSep ", " (entry: entry.plugin) entries
      }"
    ) collisions;

  compositionErrors = menuCollisions "recipe" recipes ++ menuCollisions "mechanism" mechanisms;

  top =
    (lib.evalModules {
      specialArgs = {
        inherit
          credentials
          credentialOf
          exposureRank
          vaultProviders
          credentialEdges
          recipes
          mechanisms
          landingsByCredential
          landingRecipes
          ;
        rawDevices = raw.devices or { };
        pluginDiagnostics = lib.concatMap (plugin: plugin.diagnostics) (lib.attrValues composed);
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

  resourceClaims = lib.concatLists (
    lib.mapAttrsToList (
      credentialName: perDevice:
      lib.concatLists (
        lib.mapAttrsToList (
          deviceName: landing:
          if !(credentials ? ${credentialName}) || !(devices ? ${deviceName}) then
            [ ]
          else
            let
              credential = credentials.${credentialName};
            in
            map (resource: {
              owner = "${credentialName}/${deviceName}";
              serial = devices.${deviceName}.serial;
              inherit resource;
            }) (composed.${credential.type}.landingResources { inherit landing credential; })
        ) perDevice
      )
    ) landingsByCredential
  );

  resourceOwners = lib.groupBy (
    claim:
    builtins.toJSON [
      claim.serial
      claim.resource
    ]
  ) resourceClaims;
  resourceAssertions =
    map (claim: {
      assertion = claim.serial != null && claim.serial != "";
      message = "landing '${claim.owner}' claims a physical resource but its device declares no serial";
    }) resourceClaims
    ++ lib.mapAttrsToList (_: claims: {
      assertion = lib.length claims == 1;
      message = "physical resource collision on serial ${toString (lib.head claims).serial} ${builtins.toJSON (lib.head claims).resource}: ${
        lib.concatMapStringsSep ", " (claim: claim.owner) claims
      }";
    }) resourceOwners;

  # Emit the same physical identity for collision checks and runtime consumers.
  devices = lib.mapAttrs (
    _: device: device // { serial = normalizeSerial device.serial; }
  ) top.devices;

  normalizeSerial =
    serial:
    if
      serial != null
      && builtins.match "[0-9]+" serial != null
      && lib.hasPrefix "0" serial
      && builtins.stringLength serial > 1
    then
      normalizeSerial (lib.removePrefix "0" serial)
    else
      serial;

  provisioningClaims = lib.concatLists (
    lib.mapAttrsToList (
      device: declaration:
      map (applet: {
        owner = "${device}.${applet}";
        inherit (declaration) serial;
        resource = [
          "provision"
          applet
        ];
      }) (lib.attrNames declaration.provision)
    ) devices
  );

  provisioningOwners = lib.groupBy (
    claim:
    builtins.toJSON [
      claim.serial
      claim.resource
    ]
  ) provisioningClaims;
  provisioningAssertions = lib.mapAttrsToList (_: claims: {
    assertion = lib.length claims == 1;
    message = "duplicate provisioning owners: ${
      lib.concatMapStringsSep ", " (claim: claim.owner) claims
    }";
  }) provisioningOwners;

  # Check the expanded namespace, including implicit device targets and side aliases.
  targetKinds = [
    "credentials"
    "landings"
    "groups"
    "outputs"
    "materializations"
    "deviceSecrets"
    "artifacts"
  ];
  selectorClaims =
    lib.concatMap (kind: lib.attrNames manifest.${kind}) targetKinds
    ++ lib.attrNames top.identities
    ++ lib.concatLists (
      lib.mapAttrsToList (
        name: landing: map (side: "${name}.${side}") (lib.attrNames landing.artifacts)
      ) manifest.landings
    );
  selectorAssertions = lib.mapAttrsToList (name: claims: {
    assertion = lib.length claims == 1;
    message = "target selector collision: ${name}";
  }) (lib.groupBy (name: name) selectorClaims);

  # Side selectors alias their producer and do not claim separate storage.
  boxClaims = lib.concatMap (
    kind:
    lib.concatLists (
      lib.mapAttrsToList (
        name: value:
        let
          generated = lib.any (landing: landing.credential == name && landing.recipe == "generate-on-card") (
            lib.attrValues manifest.landings
          );
          sides =
            if kind == "credentials" then
              (
                if generated then
                  [ ]
                else
                  [
                    "secret"
                    "public"
                  ]
              )
            else if kind == "landings" then
              lib.attrNames value.artifacts
            else
              [ value.class ];
          type = value.type or value.materializedBy;
          owner = if kind == "deviceSecrets" then "${value.device}/${value.applet}" else name;
        in
        map (side: {
          key = builtins.toJSON [
            side
            type
            owner
          ];
          inherit name;
        }) sides
      ) manifest.${kind}
    )
  ) (lib.filter (kind: kind != "artifacts") targetKinds);
  boxAssertions = lib.mapAttrsToList (_: claims: {
    assertion = lib.length claims == 1;
    message = "artifact storage collision: ${lib.concatMapStringsSep ", " (claim: claim.name) claims}";
  }) (lib.groupBy (claim: claim.key) boxClaims);

  baseRefusals = lib.filter (assertion: !assertion.assertion) (
    top.assertions
    ++ resourceAssertions
    ++ provisioningAssertions
    ++ lib.concatMap (credential: credential.assertions) (lib.attrValues credentials)
  );

  refusals =
    if baseRefusals != [ ] then
      baseRefusals
    else
      lib.filter (assertion: !assertion.assertion) (selectorAssertions ++ boxAssertions);

  # An artifact's directory is cryptid's to decide, so it is derived rather than
  artifactType =
    name:
    if credentials ? ${credentialOf name} then
      credentials.${credentialOf name}.type
    else if top.groups ? ${name} then
      artifactType (lib.head top.groups.${name}.members).name
    else
      artifactType (lib.head top.outputs.${name}.inputs);

  # `materializedBy` and no per-applet secret list, only `provision.<applet>` blocks, and
  provisionedDevices = lib.filterAttrs (_: device: device.provision != { }) devices;

  manifest =
    builtins.removeAttrs top [
      "assertions"
      "_module"
    ]
    // {
      inherit devices;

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

      # Credential recipes and their files have different names. A side has its own
      # class and generation box even when both sides are built by one apply batch.
      artifacts = lib.listToAttrs (
        lib.concatLists (
          lib.mapAttrsToList (
            name: credential:
            map (side: {
              name = "${name}.${side}";
              value = {
                inherit side;
                credential = name;
                type = credential.type;
                class = if side == "private" then "secret" else "public";
                payload = composed.${credential.type}.credentialPayloads.${side} or null;
                directory = "${if side == "private" then "private" else "public"}/${credential.type}";
              };
            }) (lib.optional (!generatedOnCard name) "private" ++ [ "public" ])
          ) credentials
        )
      );

      groups = lib.mapAttrs (
        name: group:
        group
        // {
          # The owning plugin, derived once here rather than by every reader walking
          materializedBy = artifactType name;
          payload = group.output;
          path = "${tree group.class}/${artifactType name}/${group.output}";
        }
      ) top.groups;

      outputs = lib.mapAttrs (
        name: output:
        let
          mechanism = mechanisms.${output.plugin}.${output.mechanism};
        in
        output
        // {
          inherit (mechanism) derived payload;
          type = artifactType name;
          directory = "${tree output.class}/${artifactType name}";
        }
      ) top.outputs;

      # `landings.<credential>.<device>`, flattened to one target per pair, named
      # `<credential>/<device>` -- a slash-joined name resolves through
      # `home.artifact_name` exactly as a credential's own does, which is what lets a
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
                serial = devices.${deviceName}.serial;
                inputs = composed.${credentials.${credentialName}.type}.landingInputs {
                  inherit
                    lib
                    landing
                    credentialName
                    deviceName
                    ;
                  credential = credentials.${credentialName};
                };
                artifacts =
                  (lib.optionalAttrs hasSecret {
                    secret = {
                      class = "secret";
                      payload = (composed.${credentials.${credentialName}.type}.landingPayloads landing).secret or null;
                    };
                  })
                  // {
                    public = {
                      class = "public";
                      payload = (composed.${credentials.${credentialName}.type}.landingPayloads landing).public or null;
                    };
                  };
              };
            }) perDevice
          ) landingsByCredential
        )
      );

      # There is exactly one device plugin, so `type`/`materializedBy` below is the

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
                serial = device.serial;
                # The producers, carried on the target rather than left for a reader to
                pins = settings.pins;
                retries = settings.retries;
                payload = "secrets.env";
              };
            }) device.provision
          ) provisionedDevices
        )
      );

      materializations = lib.mapAttrs (name: device: {
        materializedBy = "yubikey";
        class = "secret";
        members = lib.attrNames device.provision;
        output = "${name}.env";
        payload = "${name}.env";
        path = "private/yubikey/${name}.env";
        # See `deviceSecrets.serial` above -- carried for the same reason, even though
        serial = device.serial;
      }) provisionedDevices;
    };
in
if compositionErrors != [ ] then
  throw ("cryptid: ambiguous plugin composition:\n" + lib.concatStringsSep "\n" compositionErrors)
else if refusals == [ ] then
  manifest
else
  throw (
    "the schema was refused:\n"
    + lib.concatMapStringsSep "\n" (refusal: "  - ${refusal.message}") refusals
  )
