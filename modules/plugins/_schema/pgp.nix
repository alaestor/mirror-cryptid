# The PGP credential plugin's schema module: what it can do, and what it adds to the
# declaration language. A file rather than an inline attrset because the runtime schema
# evaluator names composed plugins by path (see modules/core/package.nix).
{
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
          plugin interprets it — equality across two curve names is a coincidence of
          spelling, not compatibility (ADR-0038) — so it lives here rather than in the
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
          plugin, so it lives under `config` rather than the shared base
          (ADR-0039). Meaningless on a sign/encrypt/authenticate subkey — it wears the
          identities its `certifiedBy` primary already carries — so it defaults empty
          rather than being mandatory for every `pgp` credential.
        '';
      };

      options.certifiedBy = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          The certification primary that certifies this subkey, named rather than
          declared twice (ADR-0070). Set only on a sign/encrypt/authenticate subkey; a
          certification primary names none. Resolved and validated by core through
          `references` below, folded into the one dependency graph ADR-0040 describes.
        '';
      };
    };

  # ADR-0070: PGP's motivating case for a typed reference edge -- a subkey's
  # `certifiedBy` names the primary that certifies it. `null` on a primary contributes no
  # edge; a string on a subkey does.
  references = [ [ "certifiedBy" ] ];

  # `mutually-encryptable` (ADR-0048, retiring ADR-0046's boolean policy): a group that
  # selects it materializes a keyring every member can be a recipient of. Takes its members
  # unqualified -- there is nothing to qualify a pgp certificate with -- so the module is
  # empty.
  recipes.mutually-encryptable = { };

  # `oct` both generates on-card and imports (ADR-0065), so `pgp` is the only plugin in
  # this segment publishing both origins -- `copy-to-card` never disturbs the vault copy
  # it stages from, and is how one subkey lands on a second token without a second
  # `generate-on-card` (refused: at most one landing of a credential may mint on-card).
  landingRecipes = [
    "generate-on-card"
    "copy-to-card"
  ];

  # No `slot` here (ADR-0064/schema.md#landing): OpenPGP's SIG/DEC/AUT slots follow
  # one-to-one from the credential's own `purpose`, so a field here would only let an
  # operator declare a contradiction with what `purpose` already says.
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
          `oct`'s own touch-policy vocabulary for this slot (ADR-0066). Mandatory, no
          default -- every value here is a real, distinct policy `oct` enforces
          differently, and inventing a default would be cryptid picking a security
          posture the operator never declared.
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
      # ADR-0070: the SIG slot holds one key. A hardware-exposure certification
      # primary's own landing and a signing-purpose subkey's landing name the same
      # device only when `oct admin generate` would remint one to write the other --
      # an evaluation-time refusal, not a `destructive` report, because there is no
      # step here an operator should be *offered* (landing.py's own docstring names
      # the same fact for the joint-generate case this mirrors at the schema level).
      pgpCredentialNames = lib.filter (name: (credentials.${name}.type or null) == "pgp") (
        lib.attrNames credentials
      );

      landedOn = name: lib.attrNames (landingsByCredential.${name} or { });

      primaries = lib.filter (
        name: credentials.${name}.purpose == "certification" && credentials.${name}.exposure == "hardware"
      ) pgpCredentialNames;

      signers = lib.filter (name: credentials.${name}.purpose == "signing") pgpCredentialNames;

      sigCollisions = lib.concatMap (
        primary:
        lib.concatMap (
          device:
          map (signer: { inherit primary device signer; }) (
            lib.filter (signer: lib.elem device (landedOn signer)) signers
          )
        ) (landedOn primary)
      ) primaries;

      # ADR-0075: `certifiedBy` names a primary whose secret must meet the subkey's own
      # secret to author the binding -- true only in the vault. A `generate-on-card`
      # landing's whole point is that the subkey's secret never leaves the token, so the
      # pair is a contradiction knowable from the declaration alone, with no token in
      # hand.
      generateOnCardCollisions = lib.concatMap (
        name:
        let
          credential = credentials.${name};
          landings = landingsByCredential.${name} or { };
        in
        if credential.config.certifiedBy or null == null then
          [ ]
        else
          lib.concatMap (
            deviceName:
            if (landings.${deviceName}.recipe or null) == "generate-on-card" then
              [ { inherit name deviceName; } ]
            else
              [ ]
          ) (lib.attrNames landings)
      ) pgpCredentialNames;
    in
    {
      config.assertions =
        lib.concatLists (
          lib.mapAttrsToList (
            name: group:
            let
              members = lib.filter (member: credentials ? ${member.name}) group.members;
              pgpMembers = lib.all (member: credentials.${member.name}.type == "pgp") members;
              algorithms = lib.unique (map (member: credentials.${member.name}.config.algorithm) members);
            in
            [
              {
                # `algorithm` is this plugin's own vocabulary (ADR-0038), so this only has
                # an opinion once every member is both declared and this plugin's; a
                # mixed-type group is core's own refusal to make, not this one's.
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
          message = "credential '${collision.name}' names a `certifiedBy` primary and carries a `generate-on-card` landing on device '${collision.deviceName}' -- `certifiedBy` asserts that primary's secret signed this key's binding, which is only ever true where both secrets meet in one process (ADR-0075). A card-generated subkey is its own keyset's member instead (ADR-0076): drop `certifiedBy`, or land this credential with `copy-to-card` under a vault-resident primary.";
        }) generateOnCardCollisions;
    };
}
