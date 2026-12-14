# The PGP credential plugin's schema module: capabilities, options, and validation assertions.
{
  diagnostics = [
    "pgp-group-materialization"
    "pgp-landing-unrecorded"
    "pgp-landing-mismatch"
    "pgp-landing-matches"
    "pgp-touch-policy-drift"
    "pgp-source-cert-missing"
    "pgp-secret-material-missing"
    "pgp-key-revoked"
    "pgp-cansign-agrees"
    "pgp-userids-agree"
    "pgp-key-cert-mismatch"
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
        type = lib.types.enum [
          "ed25519"
          "rsa4096"
        ];
        description = ''
          The concrete curve or key type, in this plugin's own vocabulary. Only this
          plugin interprets it; equality across two curve names is a coincidence of
          spelling, not compatibility, so it lives here rather than in the shared base.
        '';
      };

      options.expiry = lib.mkOption {
        type = lib.types.nullOr (lib.types.strMatching "(never|[1-9][0-9]*(y|mo|w|d))");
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

      options.canSign = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Whether a certification primary also carries the OpenPGP signing capability
          (`CS` rather than certify-only `C`). Defaults `false` on vault-minted primaries,
          must be `true` on `generate-on-card` primaries (OpenPGP cards always mint the
          SIG slot with both Certify and Sign), and is disallowed on subkeys.
        '';
      };
    };

  # `certifiedBy` names the certifying primary; `null` on a primary contributes no edge.
  references = [ [ "certifiedBy" ] ];

  landingResources =
    { credential, ... }:
    [
      {
        applet = "openpgp";
        slot =
          {
            certification = "sig";
            signing = "sig";
            encryption = "dec";
            authentication = "aut";
          }
          .${credential.purpose};
      }
    ];

  landingInputs =
    {
      lib,
      landing,
      credential,
      ...
    }:
    lib.optional (
      landing.recipe == "generate-on-card" && credential.config.certifiedBy != null
    ) "${lib.removeSuffix ".private" credential.config.certifiedBy}.public";

  # Certificate merging does not prove that every member can encrypt/decrypt.
  # Keep ordinary merge groups, but do not advertise an unimplemented proof recipe.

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

      isPgp = name: (credentials.${name}.type or null) == "pgp";
      isPrimary = name: isPgp name && credentials.${name}.purpose == "certification";

      hasVaultPrivate =
        name:
        !lib.any (landing: landing.recipe == "generate-on-card") (
          lib.attrValues (landingsByCredential.${name} or { })
        );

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

      certifierAssertions = lib.concatMap (
        name:
        let
          credential = credentials.${name};
          reference = credential.config.certifiedBy;
          primary = if reference == null then "" else lib.removeSuffix ".private" reference;
        in
        [
          {
            assertion =
              hasVaultPrivate name || credential.config.expiry == null || credential.config.expiry == "never";
            message = "OpenPGP credential '${name}' uses generate-on-card and cannot declare a finite expiry (${toString credential.config.expiry}); oct admin generate sets no expiry";
          }
        ]
        ++ (
          if isPrimary name then
            [
              {
                assertion = reference == null;
                message = "certification primary '${name}' may not set certifiedBy";
              }
              {
                assertion = credential.config.userids != [ ];
                message = "certification primary '${name}' must declare at least one user ID in config.userids";
              }
              {
                assertion = lib.all (uid: builtins.match "[[:space:]]*" uid == null) credential.config.userids;
                message = "certification primary '${name}' must not contain blank user IDs in config.userids";
              }
              {
                assertion = hasVaultPrivate name || credential.config.canSign;
                message = "OpenPGP certification primary '${name}' uses generate-on-card and must set config.canSign = true: OpenPGP cards always mint the SIG slot with both Certify and Sign";
              }
            ]
          else
            [
              {
                assertion = reference != null && lib.hasSuffix ".private" reference && isPrimary primary;
                message = "OpenPGP subkey '${name}' requires certifiedBy to name the .private side of an OpenPGP certification primary";
              }
              {
                assertion = credential.config.userids == [ ];
                message = "OpenPGP subkey '${name}' must not declare config.userids; user IDs belong to the certification primary";
              }
              {
                assertion = !credential.config.canSign;
                message = "OpenPGP subkey '${name}' cannot set config.canSign; only certification primaries opt into signing capability";
              }
              {
                assertion = !(credential.purpose == "signing" && !hasVaultPrivate name);
                message = "OpenPGP signing subkey '${name}' cannot use generate-on-card; OpenPGP cards place the certification primary in the SIG slot";
              }
              {
                assertion =
                  !(isPrimary primary && !hasVaultPrivate name)
                  || credential.config.algorithm == credentials.${primary}.config.algorithm;
                message = "OpenPGP subkey '${name}' (${credential.config.algorithm}) must match its generate-on-card primary '${primary}' (${
                  credentials.${primary}.config.algorithm
                })";
              }
            ]
            ++
              map
                (device: {
                  assertion =
                    isPrimary primary
                    && (landingsByCredential.${primary}.${device}.recipe or null) == "generate-on-card";
                  message = "OpenPGP subkey '${name}' must be co-resident with its declared certification primary on '${device}': the primary's generate-on-card landing mints the whole keyset";
                })
                (
                  lib.filter (device: landingsByCredential.${name}.${device}.recipe == "generate-on-card") (
                    landedOn name
                  )
                )
        )
      ) pgpCredentialNames;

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
            material = lib.removeSuffix ".${materialSide}" output.config.material;
            certifier = lib.removeSuffix ".private" output.config.certifier;
          in
          lib.optional
            (lib.elem mechanism [
              "pgp-revoke"
              "pgp-certify"
            ])
            {
              assertion =
                lib.hasSuffix ".${materialSide}" output.config.material
                && isPgp material
                && (materialSide != "private" || (isPrimary material && hasVaultPrivate material));
              message = "output '${name}' using ${mechanism} requires an OpenPGP .${materialSide} material artifact${
                lib.optionalString (materialSide == "private") " of a vault-resident certification primary"
              }";
            }
          ++ lib.optional (mechanism == "pgp-certify") {
            assertion =
              lib.hasSuffix ".private" output.config.certifier && isPgp certifier && hasVaultPrivate certifier;
            message = "output '${name}' using pgp-certify requires an OpenPGP .private certifier artifact";
          }
        ) config.outputs
      );

    in
    {
      config.assertions =
        outputSideAssertions
        ++ certifierAssertions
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
