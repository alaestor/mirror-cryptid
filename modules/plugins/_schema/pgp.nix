# The PGP credential plugin's schema module: what it can do, and what it adds to the
{
  diagnostics = [
    "pgp-group-materialization"
    "pgp-landing-unrecorded"
    "pgp-landing-mismatch"
    "pgp-landing-matches"
    "pgp-touch-policy-drift"
    "pgp-secret-material-missing"
    "pgp-algorithm-agrees"
    "pgp-expiry-imminent"
    "sole-certifier"
    "undeclared-on-card-key"
    "pgp-revoke-currency"
    "pgp-certify-currency"
  ];
  credentialPayloads = {
    private = "key.pgp";
    public = "cert.pgp";
  };
  landingPayloads = _: { public = "landing.json"; };
  # An OpenPGP key can carry any of the four capabilities as key flags.
  purposes = [
    "certification"
    "signing"
    "encryption"
    "authentication"
  ];

  credential =
    { lib, ... }:
    {
      options.algorithm = lib.mkOption {
        type = lib.types.str;
        description = ''
          The concrete curve or key type, in this plugin's own vocabulary. Only this
          plugin interprets it, equality across two curve names is a coincidence of
          spelling, not compatibility, so it lives here rather than in the
          shared base. See schema.md's "Algorithm compatibility".
        '';
      };

      options.expiry = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          The expiry OpenPGP itself carries, which is a different thing from
          `rotationCadence`: this one is enforced by every implementation that reads the
          key, that one is cryptid's policy about when to act. A PGP-native concept, so
          it lives here rather than in the shared base.
        '';
      };

      options.userids = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = ''
          The user IDs a primary key is certified under. PGP-native and read only by this
          plugin, so it lives under `config` rather than the shared base.
          Meaningless on a sign/encrypt/authenticate subkey — it wears the
          identities its `certifiedBy` primary already carries — so it defaults empty
          rather than being mandatory for every `pgp` credential.
        '';
      };

      options.certifiedBy = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          The certification primary that certifies this subkey, named rather than
          declared twice. Set only on a sign/encrypt/authenticate subkey; a
          certification primary names none. Resolved and validated by core through
          `references` below, folded into the one dependency graph.
        '';
      };
    };

  # `certifiedBy` names the primary that certifies it. `null` on a primary contributes no
  references = [ [ "certifiedBy" ] ];

  recipes.mutually-encryptable = { };

  mechanisms.pgp-revoke = {
    payload = "revocation.pgp";
    config =
      { lib, ... }:
      {
        options.material = lib.mkOption {
          type = lib.types.str;
          description = "The certification primary this revocation certificate revokes.";
        };
      };
    references = [ [ "material" ] ];
  };

  mechanisms.pgp-certify = {
    payload = "certification.pgp";
    config =
      { lib, ... }:
      {
        options.material = lib.mkOption {
          type = lib.types.str;
          description = "The primary whose user IDs this certification vouches for.";
        };

        options.certifier = lib.mkOption {
          type = lib.types.str;
          description = ''
            The certification primary making the statement. A third-party certification
            is a different relation from `certifiedBy`, which binds a subkey to its own
            primary: this one is one primary vouching publicly for another's identity.
          '';
        };
      };
    references = [
      [ "material" ]
      [ "certifier" ]
    ];
  };

  landingRecipes = [
    "generate-on-card"
    "copy-to-card"
  ];

  # (`constants.LANDING_RECORD`'s own comment: "never a secret-class stub"). The one file
  landingHasSecret = false;

  landing =
    { lib, ... }:
    {
      options.touchPolicy = lib.mkOption {
        type = lib.types.enum [
          "Off"
          "On"
          "Fixed"
          "Cached"
        ];
        description = ''
          `oct`'s own touch-policy vocabulary for this slot. Mandatory, no
          default -- every value here is a real, distinct policy `oct` enforces
          differently, and inventing a default would be cryptid picking a security
          posture the operator never declared.
        '';
      };

      options.allowIrreversible = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Explicit acknowledgement that this landing may select an OpenPGP policy which
          cannot be relaxed without deleting the private key. Leave false for `Off`, `On`,
          and `Cached`.
        '';
      };
    };

  schema =
    {
      lib,
      config,
      credentials,
      landingsByCredential,
      ...
    }:
    let
      pgpCredentialNames = lib.filter (name: (credentials.${name}.type or null) == "pgp") (
        lib.attrNames credentials
      );

      landedOn = name: lib.attrNames (landingsByCredential.${name} or { });

      hasVaultPrivate =
        name:
        !lib.any (landing: landing.recipe == "generate-on-card") (
          lib.attrValues (landingsByCredential.${name} or { })
        );

      primaries = lib.filter (name: credentials.${name}.purpose == "certification") pgpCredentialNames;

      signers = lib.filter (name: credentials.${name}.purpose == "signing") pgpCredentialNames;

      fixedWithoutAcknowledgement = lib.concatMap (
        name:
        map (device: { inherit name device; }) (
          lib.filter (
            device:
            let
              landing = landingsByCredential.${name}.${device};
            in
            landing.config.touchPolicy == "Fixed" && !landing.config.allowIrreversible
          ) (landedOn name)
        )
      ) pgpCredentialNames;

      acknowledgementWithoutFixed = lib.concatMap (
        name:
        map (device: { inherit name device; }) (
          lib.filter (
            device:
            let
              landing = landingsByCredential.${name}.${device};
            in
            landing.config.allowIrreversible && landing.config.touchPolicy != "Fixed"
          ) (landedOn name)
        )
      ) pgpCredentialNames;

      sigCollisions = lib.concatMap (
        primary:
        lib.concatMap (
          device:
          map (signer: { inherit primary device signer; }) (
            lib.filter (signer: lib.elem device (landedOn signer)) signers
          )
        ) (landedOn primary)
      ) primaries;

      generateOnCardCollisions = lib.concatMap (
        name:
        let
          credential = credentials.${name};
          certifiedBy = credential.config.certifiedBy or null;
          landings = landingsByCredential.${name} or { };
          onCardDevices = lib.filter (
            deviceName: (landings.${deviceName}.recipe or null) == "generate-on-card"
          ) (lib.attrNames landings);
          primaryOnCardDevices =
            if certifiedBy == null || !(credentials ? ${lib.removeSuffix ".private" certifiedBy}) then
              [ ]
            else
              lib.filter (
                deviceName:
                (landingsByCredential.${lib.removeSuffix ".private" certifiedBy}.${deviceName}.recipe or null)
                == "generate-on-card"
              ) (lib.attrNames (landingsByCredential.${lib.removeSuffix ".private" certifiedBy} or { }));
        in
        if certifiedBy == null || credential.purpose != "signing" then
          [ ]
        else
          map (deviceName: { inherit name deviceName certifiedBy; }) (
            lib.filter (deviceName: !(lib.elem deviceName primaryOnCardDevices)) onCardDevices
          )
      ) pgpCredentialNames;

      # On-card material appears only when a primary's own landing mints the keyset,
      # so a subkey landed `generate-on-card` onto a token no primary mints on
      # names a slot nothing will ever fill.
      mintingDevices = lib.concatMap (
        name:
        lib.filter (
          deviceName: (landingsByCredential.${name}.${deviceName}.recipe or null) == "generate-on-card"
        ) (landedOn name)
      ) (lib.filter (name: credentials.${name}.purpose == "certification") pgpCredentialNames);

      # A certification is a statement about a separate entity's identity, so each of
      # these is a declaration where no such statement exists to be made. Refused at
      # evaluation rather than at `apply`, where it would cost an unlocked vault to
      # discover.
      certifyAssertions = lib.concatLists (
        lib.mapAttrsToList (
          name: output:
          let
            material = output.config.material;
            certifier = output.config.certifier;
          in
          [
            {
              assertion = lib.removeSuffix ".public" material != lib.removeSuffix ".private" certifier;
              message = "output '${name}' certifies '${material}' with itself, which states nothing a self-signature in that certificate does not already say. Name a different `certifier`.";
            }
            {
              assertion =
                !(credentials ? ${lib.removeSuffix ".private" certifier})
                || credentials.${lib.removeSuffix ".private" certifier}.purpose == "certification";
              message = "output '${name}' names certifier '${certifier}', which is not a certification primary";
            }
            {
              assertion =
                !(credentials ? ${lib.removeSuffix ".public" material})
                || (credentials.${lib.removeSuffix ".public" material}.config.certifiedBy or null) == null;
              message = "output '${name}' certifies '${material}', which is a subkey certified by '${
                toString (credentials.${lib.removeSuffix ".public" material}.config.certifiedBy or null)
              }'. A third-party certification binds a user ID on a primary, and a subkey wears the identities its own primary already carries -- certify '${
                toString (credentials.${lib.removeSuffix ".public" material}.config.certifiedBy or null)
              }' instead.";
            }
          ]
        ) (lib.filterAttrs (_: output: output.mechanism == "pgp-certify") config.outputs)
      );

      outputSideAssertions = lib.concatLists (
        lib.mapAttrsToList (
          name: output:
          let
            mechanism = output.mechanism;
            materialSide = if mechanism == "pgp-certify" then "public" else "private";
          in
          lib.optional
            (lib.elem mechanism [
              "pgp-revoke"
              "pgp-certify"
            ])
            {
              assertion =
                lib.hasSuffix ".${materialSide}" output.config.material
                && credentials ? ${lib.removeSuffix ".${materialSide}" output.config.material}
                && (
                  materialSide != "private" || hasVaultPrivate (lib.removeSuffix ".private" output.config.material)
                );
              message = "output '${name}' using ${mechanism} requires a .${materialSide} material artifact";
            }
          ++ lib.optional (mechanism == "pgp-certify") {
            assertion =
              lib.hasSuffix ".private" output.config.certifier
              && credentials ? ${lib.removeSuffix ".private" output.config.certifier}
              && hasVaultPrivate (lib.removeSuffix ".private" output.config.certifier);
            message = "output '${name}' using pgp-certify requires a .private certifier artifact";
          }
        ) config.outputs
      );

      unmintableOnCard = lib.concatMap (
        name:
        if credentials.${name}.purpose == "certification" then
          [ ]
        else
          map (deviceName: { inherit name deviceName; }) (
            lib.filter (
              deviceName:
              (landingsByCredential.${name}.${deviceName}.recipe or null) == "generate-on-card"
              && !(lib.elem deviceName mintingDevices)
            ) (landedOn name)
          )
      ) pgpCredentialNames;
    in
    {
      config.assertions =
        outputSideAssertions
        ++ lib.concatLists (
          lib.mapAttrsToList (
            name: group:
            let
              members = lib.filter (
                member: credentials ? ${lib.removeSuffix ".public" (lib.removeSuffix ".private" member.name)}
              ) group.members;
              pgpMembers = lib.all (
                member:
                credentials.${lib.removeSuffix ".public" (lib.removeSuffix ".private" member.name)}.type == "pgp"
              ) members;
              algorithms = lib.unique (
                map (
                  member:
                  credentials.${lib.removeSuffix ".public" (lib.removeSuffix ".private" member.name)}.config.algorithm
                ) members
              );
            in
            [
              {
                assertion =
                  members != group.members
                  || !pgpMembers
                  || group.recipe != "mutually-encryptable"
                  || lib.length algorithms <= 1;
                message = "group '${name}' requires mutual encryptability, but its members record incompatible algorithms: ${toString algorithms}";
              }
            ]
          ) config.groups
        )
        ++ map (collision: {
          assertion = false;
          message = "credential '${collision.primary}' is a hardware-exposure certification primary landed on device '${collision.device}', and '${collision.signer}' is a signing subkey landed on the same device -- the OpenPGP applet's SIG slot cannot hold both, since `oct admin generate` mints SIG on every invocation. Land '${collision.signer}' on a different device, or do not land '${collision.primary}' on '${collision.device}'.";
        }) sigCollisions
        ++ map (collision: {
          assertion = false;
          message = "credential '${collision.name}' is a signing subkey naming `certifiedBy` primary '${collision.certifiedBy}', but is not co-resident with it: it carries a `generate-on-card` landing on device '${collision.deviceName}', and '${collision.certifiedBy}' names no `generate-on-card` landing on that same device. Land '${collision.certifiedBy}' on '${collision.deviceName}' with `generate-on-card` too, or land '${collision.name}' with `copy-to-card` under a vault-resident '${collision.certifiedBy}' instead.";
        }) generateOnCardCollisions
        ++ map (collision: {
          assertion = false;
          message = "credential '${collision.name}' carries a `generate-on-card` landing on device '${collision.deviceName}', but no certification primary is landed there with `generate-on-card`. On-card material appears only when a primary's landing mints the whole keyset, so that slot has nothing to fill it. Land the primary on '${collision.deviceName}' with `generate-on-card`, or land '${collision.name}' with `copy-to-card`.";
        }) unmintableOnCard
        ++ map (landing: {
          assertion = false;
          message = "landing '${landing.name}/${landing.device}' selects touchPolicy = Fixed, which cannot be relaxed without deleting the private key. Set config.allowIrreversible = true to acknowledge that consequence.";
        }) fixedWithoutAcknowledgement
        ++ map (landing: {
          assertion = false;
          message = "landing '${landing.name}/${landing.device}' sets config.allowIrreversible = true without selecting touchPolicy = Fixed. Remove the stale acknowledgement.";
        }) acknowledgementWithoutFixed
        ++ certifyAssertions;
    };
}
