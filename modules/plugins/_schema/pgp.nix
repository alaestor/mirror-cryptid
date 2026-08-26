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
    };

  schema =
    {
      lib,
      config,
      credentials,
      ...
    }:
    {
      options.identity = lib.mkOption {
        default = { };
        description = ''
          A person or role, and the certification key that speaks for them. This is PGP's
          hard relation -- a primary certifies its subkeys -- and it has no meaning
          outside this plugin.
        '';
        type = lib.types.attrsOf (
          lib.types.submodule {
            options = {
              userids = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                description = "The user IDs the primary key is certified under.";
              };

              primary = lib.mkOption {
                type = lib.types.str;
                description = ''
                  The declared credential that certifies for this identity. A reference,
                  never an inline declaration: every credential is declared once, in
                  `credentials`.
                '';
              };
            };
          }
        );
      };

      config.assertions =
        lib.concatLists (
          lib.mapAttrsToList (name: identity: [
            {
              assertion = credentials ? ${identity.primary};
              message = "identity '${name}' names primary '${identity.primary}', which is not declared";
            }
            {
              assertion =
                !(credentials ? ${identity.primary})
                || (
                  credentials.${identity.primary}.type == "pgp"
                  && credentials.${identity.primary}.purpose == "certification"
                );
              message = "identity '${name}' names primary '${identity.primary}', which is not a certification-purpose pgp credential";
            }
            {
              assertion = identity.userids != [ ];
              message = "identity '${name}' declares no user IDs";
            }
          ]) config.identity
        )
        ++ lib.concatLists (
          lib.mapAttrsToList (
            name: group:
            let
              members = lib.filter (member: credentials ? ${member}) group.members;
              pgpMembers = lib.all (member: credentials.${member}.type == "pgp") members;
              algorithms = lib.unique (map (member: credentials.${member}.config.algorithm) members);
            in
            [
              {
                # `algorithm` is this plugin's own vocabulary (ADR-0038), so this only has
                # an opinion once every member is both declared and this plugin's; a
                # mixed-type group is core's own refusal to make, not this one's.
                assertion =
                  members != group.members
                  || !pgpMembers
                  || !group.policy.mutually-encryptable
                  || lib.length algorithms <= 1;
                message = "group '${name}' requires mutual encryptability, but its members record incompatible algorithms: ${toString algorithms}";
              }
            ]
          ) config.groups
        );
    };
}
