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
        description = ''
          The user IDs a primary key is certified under. PGP-native and read only by this
          plugin, so it lives under `config` rather than the shared base
          (ADR-0039).
        '';
      };
    };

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
      ...
    }:
    {
      config.assertions = lib.concatLists (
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
      );
    };
}
