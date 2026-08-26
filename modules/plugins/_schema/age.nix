# The age credential plugin's schema module: what it can do, and what it adds to the
# declaration language. A file rather than an inline attrset for the same reason pgp.nix
# is: the runtime schema evaluator names composed plugins by path (see modules/core/package.nix).
{
  # age is encryption-only, mechanically: there is no signing or authentication mode, and
  # a bare keypair carries no identity to certify.
  purposes = [ "encryption" ];

  credential =
    { lib, ... }:
    {
      options.algorithm = lib.mkOption {
        type = lib.types.enum [
          "x25519"
          "mlkem768x25519"
        ];
        description = ''
          The concrete keypair algorithm, in age's own vocabulary rather than a free
          string: the format defines exactly these values (growing only when a hardware
          recipient arrives, see plan/09-hardware-credentials), so recording them as an
          enum records a fact rather than a preference, and a typo becomes a Nix refusal
          instead of a runtime one (ADR-0038, schema.md's "Algorithm compatibility"). Only
          this plugin interprets it -- equality across two curve names is a coincidence of
          spelling, not compatibility.
        '';
      };
    };

  # No `references`: age has nothing that names another credential the way a future PGP
  # subkey's `certifiedBy` would (ADR-0040).

  # `mutually-encryptable` (ADR-0048, retiring ADR-0046's boolean policy): a group that
  # selects it materializes a recipients file every member can be a recipient of, proved
  # by a round trip. Takes its members unqualified -- there is nothing to qualify an age
  # recipient with -- so the module is empty.
  recipes.mutually-encryptable = { };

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
            ageMembers = lib.all (member: credentials.${member.name}.type == "age") members;
            algorithms = lib.unique (map (member: credentials.${member.name}.config.algorithm) members);
          in
          [
            {
              # `algorithm` is this plugin's own vocabulary (ADR-0038), so this only has
              # an opinion once every member is both declared and this plugin's; a
              # mixed-type group is core's own refusal to make, not this one's. Unlike
              # `pgp`'s equality, which approximates compatibility conservatively, age's
              # own rule *is* exact label-set agreement with no partial overlap
              # (ADR-0046), so this check models the format's own behavior rather than a
              # policy about it.
              assertion =
                members != group.members
                || !ageMembers
                || group.recipe != "mutually-encryptable"
                || lib.length algorithms <= 1;
              message = "group '${name}' requires mutual encryptability, but its members record incompatible algorithms: ${toString algorithms}";
            }
          ]
        ) config.groups
      );
    };
}
