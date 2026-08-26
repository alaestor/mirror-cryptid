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
  ...
}:
let
  # Ordered by how much of the world can reach the secret material.
  exposureRank = {
    offline = 0;
    hardware = 1;
    host-resident = 2;
  };

  memberTypes = group: lib.unique (map (member: credentials.${member}.type) group.members);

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
        assertion = lib.all (member: credentials ? ${member}) group.members;
        message = "group '${name}' names credentials that are not declared: ${
          toString (lib.filter (member: !(credentials ? ${member})) group.members)
        }";
      }
      {
        # `materializedBy` (ADR-0042) is derived from the one type the members share, so
        # the members must agree on a type or there is nothing unambiguous to derive.
        assertion =
          !(lib.all (member: credentials ? ${member}) group.members) || lib.length (memberTypes group) <= 1;
        message = "group '${name}' has no unambiguous materializer: its members mix credential types: ${toString (memberTypes group)}";
      }
      {
        assertion =
          !(lib.all (member: credentials ? ${member}) group.members)
          || group.policy.max-exposure == null
          || lib.all (
            member: exposureRank.${credentials.${member}.exposure} <= exposureRank.${group.policy.max-exposure}
          ) group.members;
        message = "group '${name}' allows at most '${toString group.policy.max-exposure}' exposure, but a member exceeds it";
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
        lib.types.submodule {
          options = {
            members = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              description = "Credential names. Membership is never implicit.";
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
                  Requires every member to be usable as a recipient alongside every other.
                  How that is judged is the owning plugin's own vocabulary (ADR-0038) —
                  for `pgp`, agreement on `algorithm` — enforced in the plugin's own
                  `schema` module. This is the policy the live post-quantum break-glass bug
                  would have failed.
                '';
              };
            };
          };
        }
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
