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

  # ADR-0071/ADR-0078: sealing, the mechanism that moves private material out of the
  # vault at all, published under `age`'s own name since encrypting to age recipients in
  # age's vocabulary is age's operation. `config.material` is the private artifact being
  # sealed; `config.recipients` is the public one naming who may open it -- named rather
  # than positional, so a mechanism cannot silently re-target which is which (the ADR's
  # whole argument). The transformation itself is plan/12's task 02, still unbuilt; this
  # is the menu entry that lets a fixture name the mechanism at all.
  mechanisms.age-encrypt = {
    config =
      { lib, ... }:
      {
        options.material = lib.mkOption {
          type = lib.types.str;
          description = "The private artifact being sealed.";
        };

        options.recipients = lib.mkOption {
          type = lib.types.str;
          description = "The declared group or credential naming who may open it.";
        };
      };
    references = [
      [ "material" ]
      [ "recipients" ]
    ];
  };

  # PIV cannot import (there is no "write this exact private key" operation
  # `age-plugin-yubikey` exposes), so unlike `pgp`, only the one origin exists to publish.
  landingRecipes = [ "generate-on-card" ];

  # `age-plugin-yubikey`'s own flags (verified against its `--help`, `age-plugin-yubikey
  # 0.5.1`): `--slot`, `--pin-policy {always,once,never}`, `--touch-policy
  # {always,cached,never}`. None default here even though the tool itself defaults two of
  # the three -- ADR-0005 leaves no protocol-level default, and `--slot`'s own tool
  # default ("first usable slot") is exactly the auto-allocation schema.md's landing
  # section says cryptid must not make on the operator's behalf.
  landing =
    { lib, ... }:
    {
      options.slot = lib.mkOption {
        # PIV's twenty retired key slots, `0x82`-`0x95`, spelled as the two lowercase hex
        # digits schema.md's own example writes (`"82"`). Hand-written rather than derived
        # from `lib.toHexString` (which returns uppercase, e.g. `"8A"` not `"8a"`, and would
        # need re-lowercasing to match): a literal list is simpler and more legible than a
        # generated one for twenty fixed values, and matches this codebase's general
        # preference for concrete over derived-and-clever. This is the PIV slot identifier
        # declared here, not `age-plugin-yubikey --slot`'s own argument (that tool takes a
        # 1-20 index into this same slot range, not the slot's hex name itself -- verified
        # against a real `age-plugin-yubikey 0.5.1`; translating between the two is the
        # plugin's `apply`, not this schema).
        type = lib.types.enum [
          "82"
          "83"
          "84"
          "85"
          "86"
          "87"
          "88"
          "89"
          "8a"
          "8b"
          "8c"
          "8d"
          "8e"
          "8f"
          "90"
          "91"
          "92"
          "93"
          "94"
          "95"
        ];
        description = ''
          Which of PIV's twenty retired slots (82-95) this identity is generated into.
          Mandatory, no default: auto-allocating into the first usable slot would be
          cryptid making a durable decision the operator would later have to
          reverse-engineer off the token itself.
        '';
      };

      options.pinPolicy = lib.mkOption {
        type = lib.types.enum [
          "always"
          "once"
          "never"
        ];
        description = ''
          `age-plugin-yubikey --pin-policy` for this slot. Mandatory, no default -- the
          tool's own default ("once") is a real security posture, not a neutral one.
        '';
      };

      options.touchPolicy = lib.mkOption {
        type = lib.types.enum [
          "always"
          "cached"
          "never"
        ];
        description = ''
          `age-plugin-yubikey --touch-policy` for this slot (ADR-0066). Mandatory, no
          default, for the same reason `pinPolicy` has none.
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
      config.assertions =
        lib.concatLists (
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
        )
        ++ lib.concatLists (
          lib.mapAttrsToList (
            name: output:
            let
              # `config.recipients` names either a declared group or a single credential
              # (plugins.md's "or a single age credential"); either way it resolves to
              # the exposure(s) of whoever could ever hold the matching private half.
              # `or null` is safe against every other mechanism's `config`, which
              # declares no `recipients` option at all (ADR-0078 -- each mechanism's
              # module is its own, and a missing option reads as a missing attribute).
              recipientsName = output.config.recipients or null;

              openable =
                if config.groups ? ${recipientsName} then
                  lib.any (
                    member: (credentials.${member.name}.exposure or "host-resident") != "host-resident"
                  ) config.groups.${recipientsName}.members
                else if credentials ? ${recipientsName} then
                  credentials.${recipientsName}.exposure != "host-resident"
                else
                  # Names nothing declared -- `outputAssertions`' own "config names an
                  # undeclared artifact" refusal already covers this; this assertion has
                  # no further opinion.
                  true;
            in
            [
              {
                # ADR-0071: a recipient set with no member the operator can open seals a
                # key nobody can open and leaves `proof` with nothing to decrypt --
                # refused at evaluation, not discovered at `apply`. `||` short-circuits
                # lazily, so `openable` is never forced for any other mechanism.
                assertion = output.mechanism != "age-encrypt" || openable;
                message = "output '${name}' seals to '${toString recipientsName}', which names no recipient the operator can open -- every member is host-resident";
              }
            ]
          ) config.outputs
        );
    };
}
