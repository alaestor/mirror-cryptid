# The top level of the declaration language, and the checks that need to see more than one
# credential at a time. Plugins layer their own top-level blocks onto this.
#
# The module system refuses an attribute no module declares, and that is kept on purpose:
# the `extension.<name>` escape hatch parked in docs/unplanned-feature-ideas.md is refused
# rather than merely unbuilt. An undeclared attribute is a typo far more often than it is
# an extension, and a schema that silently carries attributes core ignores is a schema that
# lies about what cryptid will do.
{
  lib,
  config,
  credentials,
  vaultProviders,
  credentialEdges,
  recipes,
  ...
}:
let
  # Ordered by how much of the world can reach the secret material.
  exposureRank = {
    offline = 0;
    hardware = 1;
    host-resident = 2;
  };

  memberTypes = group: lib.unique (map (member: credentials.${member.name}.type) group.members);

  # The one type a group's declared members agree on, or `null` when they are undeclared
  # or ambiguous -- the same condition `materializedBy` (ADR-0042) itself relies on not
  # holding for a schema that already fails another assertion.
  ownerType =
    group:
    let
      declared = lib.filter (member: credentials ? ${member.name}) group.members;
      types = lib.unique (map (member: credentials.${member.name}.type) declared);
    in
    if declared == [ ] || lib.length types != 1 then null else lib.head types;

  # A recipe's name, searched across every plugin's own menu rather than one type's,
  # because at the point an ingredient's qualifying schema is built the group's members
  # are not resolved yet (that happens in `credentials`, evaluated once, before this
  # module even runs -- but a *group's* member type is only known by reading `credentials`
  # back, which this lookup does not need to do: it only has to find the recipe's own
  # module to build the ingredient shape, and `ownerType`'s assertion below is what
  # actually enforces that the name belongs to the right plugin).
  recipeModule =
    name:
    if name == null then
      [ ]
    else
      lib.concatMap (menu: lib.optional (menu ? ${name}) menu.${name}) (lib.attrValues recipes);

  declared = name: credentials ? ${name} || config.groups ? ${name} || config.outputs ? ${name};

  # An output's edges are its declared inputs; a credential's are whatever its plugin's
  # `references` resolved to (ADR-0040). Nothing else in the graph has outgoing edges, so
  # everything else is a leaf the walk stops at.
  edgesOf =
    name:
    if config.outputs ? ${name} then
      config.outputs.${name}.inputs
    else if credentialEdges ? ${name} then
      credentialEdges.${name}
    else
      [ ];

  producers =
    name: lib.filter (input: config.outputs ? ${input} || credentialEdges ? ${input}) (edgesOf name);

  reachable =
    seen: name:
    if lib.elem name seen then seen else lib.foldl' reachable (seen ++ [ name ]) (producers name);

  cyclic = name: lib.any (start: lib.elem name (reachable [ ] start)) (producers name);

  groupAssertions = lib.concatLists (
    lib.mapAttrsToList (name: group: [
      {
        assertion = lib.all (member: credentials ? ${member.name}) group.members;
        message = "group '${name}' names credentials that are not declared: ${
          toString (map (member: member.name) (lib.filter (member: !(credentials ? ${member.name})) group.members))
        }";
      }
      {
        # `materializedBy` (ADR-0042) is derived from the one type the members share, so
        # the members must agree on a type or there is nothing unambiguous to derive.
        assertion =
          !(lib.all (member: credentials ? ${member.name}) group.members) || lib.length (memberTypes group) <= 1;
        message = "group '${name}' has no unambiguous materializer: its members mix credential types: ${toString (memberTypes group)}";
      }
      {
        assertion =
          !(lib.all (member: credentials ? ${member.name}) group.members)
          || group.policy.max-exposure == null
          || lib.all (
            member:
            exposureRank.${credentials.${member.name}.exposure} <= exposureRank.${group.policy.max-exposure}
          ) group.members;
        message = "group '${name}' allows at most '${toString group.policy.max-exposure}' exposure, but a member exceeds it";
      }
      {
        # The eval-time refusal ADR-0048 is for: naming a recipe no plugin publishes, or
        # one published by a plugin other than the one this group's members resolve to, is
        # unrepresentable in exactly the way an undeclared `type` already is.
        assertion = group.recipe == null || lib.elem group.recipe (lib.attrNames (recipes.${ownerType group} or { }));
        message = "group '${name}' selects recipe '${toString group.recipe}', which ${
          if ownerType group == null then
            "cannot be resolved against a plugin: its members' types are undeclared or ambiguous"
          else
            "the '${ownerType group}' plugin does not publish"
        }";
      }
    ]) config.groups
  );

  outputAssertions = lib.concatLists (
    lib.mapAttrsToList (name: output: [
      {
        assertion = lib.all declared output.inputs;
        message = "output '${name}' takes inputs that are not declared: ${
          toString (lib.filter (input: !declared input) output.inputs)
        }";
      }
      {
        assertion = !cyclic name;
        message = "output '${name}' is part of a dependency cycle";
      }
    ]) config.outputs
  );

  credentialAssertions = lib.concatLists (
    lib.mapAttrsToList (name: credential: [
      {
        assertion = credential.recovery == null || credentials ? ${credential.recovery};
        message = "credential '${name}' names recovery credential '${toString credential.recovery}', which is not declared";
      }
    ]) credentials
  );

  # Folded into the same graph `outputAssertions` walks, so a cycle through a credential
  # reference is refused exactly like a cycle through outputs (ADR-0040).
  referenceAssertions = lib.concatLists (
    lib.mapAttrsToList (name: edges: [
      {
        assertion = lib.all declared edges;
        message = "credential '${name}' has a reference naming an artifact that is not declared: ${
          toString (lib.filter (edge: !declared edge) edges)
        }";
      }
      {
        assertion = !cyclic name;
        message = "credential '${name}' is part of a dependency cycle";
      }
    ]) credentialEdges
  );
in
{
  options = {
    schemaVersion = lib.mkOption {
      type = lib.types.ints.positive;
      description = ''
        The schema's version. Mandatory with no default; migration is deliberately not
        designed until a second version exists to migrate from.
      '';
    };

    vault.provider = lib.mkOption {
      type = lib.types.enum vaultProviders;
      description = ''
        Which vault backend holds the secret material. The enum is the set of backends this
        build was composed with (ADR-0016).
      '';
    };

    devices = lib.mkOption {
      default = { };
      description = "Hardware tokens credentials may name. Nothing is inferred from a device's name.";
      type = lib.types.attrsOf (
        lib.types.submodule {
          options.meta.description = lib.mkOption {
            type = lib.types.str;
            default = "";
          };
        }
      );
    };

    identities = lib.mkOption {
      default = { };
      description = ''
        People or roles credentials may belong to. Nothing is inferred from an identity's
        name: it is also the operator's selector -- naming one on the command line expands
        to every credential that names it, uniformly for every command (ADR-0039).
      '';
      type = lib.types.attrsOf (
        lib.types.submodule {
          options.meta.description = lib.mkOption {
            type = lib.types.str;
            default = "";
          };
        }
      );
    };

    groups = lib.mkOption {
      default = { };
      description = "Sets of credentials that materialize into one artifact.";
      type = lib.types.attrsOf (
        lib.types.submodule (
          { config, ... }:
          {
            options = {
              recipe = lib.mkOption {
                type = lib.types.nullOr lib.types.str;
                default = null;
                description = ''
                  The published recipe this group materializes by (ADR-0048): an
                  operation the owning plugin performs on its members to produce this
                  group's output together with a proof that the output is what it
                  claims. Naming one no plugin publishes, or one belonging to a plugin
                  other than the members' own, is refused at evaluation -- the menu
                  lives in the plugin's schema module and nowhere else, so this is
                  unrepresentable rather than checked, the same argument ADR-0022 makes
                  for the `type` enum one level down. `null` is a group with no proof to
                  gate its `apply` on beyond the plugin's own default.
                '';
              };

              members = lib.mkOption {
                type = lib.types.listOf (
                  lib.types.coercedTo lib.types.str (member: {
                    name = member;
                  }) (
                    lib.types.submodule {
                      options.name = lib.mkOption {
                        type = lib.types.str;
                        description = "The referenced credential.";
                      };
                      imports = recipeModule config.recipe;
                    }
                  )
                );
                description = ''
                  Ingredient entries: a credential name, and whatever the selected
                  `recipe` says may qualify it. A bare name is an ingredient with no
                  arguments and keeps evaluating exactly as it did before recipes
                  existed -- `authorized_keys`'s own per-line vocabulary (`command=`,
                  `restrict`, `from=`) is the motivating case for a recipe that
                  qualifies, and is deliberately not implemented by any recipe yet.
                '';
              };

              output = lib.mkOption {
                type = lib.types.str;
                description = ''
                  The filename the materialization is written as. Only the filename: the
                  directory follows from `class` and the members' type.
                '';
              };

              class = lib.mkOption {
                type = lib.types.enum [
                  "secret"
                  "public"
                ];
                description = "Which half of the app home the materialization lives in.";
              };

              policy = {
                max-exposure = lib.mkOption {
                  type = lib.types.nullOr (
                    lib.types.enum [
                      "offline"
                      "hardware"
                      "host-resident"
                    ]
                  );
                  default = null;
                  description = "Refuses a member whose exposure is looser than this.";
                };

                mutually-encryptable = lib.mkOption {
                  type = lib.types.bool;
                  default = false;
                  description = ''
                    Requires every member to be usable as a recipient alongside every
                    other. How that is judged is the owning plugin's own vocabulary
                    (ADR-0038) -- for `pgp`, agreement on `algorithm` -- enforced in the
                    plugin's own `schema` module.

                    Superseded by `recipe` for plugins that have migrated (ADR-0048):
                    `age` selects `recipe = "mutually-encryptable"` instead and this flag
                    does nothing for it. Still load-bearing for plugins that have not --
                    see plan/06-ssh-and-the-plugin-contract/06-migrate-the-plugins-to-recipes.
                  '';
                };
              };
            };
          }
        )
      );
    };

    outputs = lib.mkOption {
      default = { };
      description = ''
        Transformations of declared artifacts. A separate block rather than an attribute on
        a credential, because an output's input may be another output.
      '';
      type = lib.types.attrsOf (
        lib.types.submodule {
          options = {
            mechanism = lib.mkOption {
              type = lib.types.str;
              description = "The transformation: `paperkey`, `qrencode`, `export-cert`, ...";
            };

            inputs = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              description = "Artifact references: credentials, groups, or other outputs.";
            };

            class = lib.mkOption {
              type = lib.types.enum [
                "secret"
                "public"
              ];
              description = "Which half of the app home the artifact lives in.";
            };
          };
        }
      );
    };

    assertions = lib.mkOption {
      type = lib.types.listOf lib.types.attrs;
      internal = true;
      default = [ ];
    };
  };

  config.assertions =
    credentialAssertions ++ groupAssertions ++ outputAssertions ++ referenceAssertions;
}
