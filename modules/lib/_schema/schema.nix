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
  mechanisms,
  landingsByCredential,
  landingRecipes,
  rawDevices ? { },
  ...
}:
let
  # Every name `settings.diagnostics.<name>` may level, core's own and closed (ADR-0073):
  # not derived from the composed plugin set (unlike `vaultProviders` above), since a
  # per-name level is a judgment about *cryptid's own* findings, and letting the enum grow
  # with whatever plugins happen to be composed would make it a moving target no operator
  # schema could reason about across a rebuild. Mirrored by hand in `src/cryptid/verify.py`'s
  # `NAMES` -- see the comment there for why this is duplicated rather than threaded through
  # `specialArgs` the way `vaultProviders` is.
  diagnosticNames = [
    "metadata-healed"
    "landing-not-observable"
    "vault-closed-unreadable"
    "declared-exists"
    "vault-closed-secret-unread"
    "secret-outside-vault"
    "stale-landing"
    "probe-requires-interaction"
    "rotation-overdue"
    "age-group-materialization"
    "age-landing-unrecorded"
    "age-landing-vanished"
    "age-landing-mismatch"
    "age-landing-matches"
    "age-attestation-unavailable"
    "age-pin-policy-drift"
    "age-touch-policy-drift"
    "age-secret-material-missing"
    "age-algorithm-agrees"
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
    "ssh-group-materialization"
    "ssh-landing-nothing-recorded"
    "ssh-landing-unconfirmable"
    "ssh-landing-application-mismatch"
    "ssh-landing-algorithm-mismatch"
    "ssh-secret-material-missing"
    "ssh-algorithm-agrees"
    "yubikey-vault-closed-unreadable"
    "yubikey-provision-matches"
    "yubikey-materialization-unprovisioned"
    "yubikey-materialization"
  ];

  diagnosticAssertions = lib.mapAttrsToList (name: _: {
    assertion = lib.elem name diagnosticNames;
    message = "settings.diagnostics.'${name}' names a diagnostic cryptid does not have; known names are: ${toString diagnosticNames}";
  }) config.settings.diagnostics;

  # Ordered by how much of the world can reach the secret material.
  exposureRank = {
    offline = 0;
    hardware = 1;
    host-resident = 2;
  };

  # A YubiKey's own transports (tooling.md); disabling both is what "stranded" means for
  # an applet declared under `provision` -- there is nothing left to reach it through.
  knownTransports = [
    "nfc"
    "usb"
  ];

  # `provision.<applet>` is declared by presence (ADR-0054): an empty block asks for
  # provisioning without saying what to provision. The module system fills in every
  # option's default before this module ever sees `config`, which is exactly the
  # information an "was this written empty" check needs, so this reads the *raw*
  # declaration passed down from eval.nix rather than the evaluated submodule.
  deviceAssertions = lib.concatLists (
    lib.mapAttrsToList (
      device: declaration:
      lib.mapAttrsToList (applet: raw: {
        assertion = raw != { };
        message = "device '${device}' declares provision.${applet} empty; say what to provision, or omit it";
      }) (declaration.provision or { })
    ) rawDevices
  );

  transportAssertions = lib.concatLists (
    lib.mapAttrsToList (
      device: declaration:
      lib.mapAttrsToList (applet: settings: {
        assertion = !(lib.all (transport: lib.elem transport settings.transports) knownTransports);
        message = "device '${device}' disables every transport for provision.${applet}, stranding it";
      }) declaration.provision
    ) config.devices
  );

  # ADR-0059: exactly one of `prompt`/`command`, no default. Checked post-default, unlike
  # `deviceAssertions` above, because "unselected" is `prompt == false && command == null`
  # regardless of whether that came from an explicit write or from the defaults.
  pinProducerAssertions = lib.concatLists (
    lib.mapAttrsToList (
      device: declaration:
      lib.concatLists (
        lib.mapAttrsToList (
          applet: settings:
          lib.mapAttrsToList (pin: producer: {
            assertion = producer.prompt != (producer.command != null);
            message = "device '${device}' provision.${applet}.pins.${pin} names no producer; declare exactly one of `prompt` or `command`";
          }) settings.pins
        ) declaration.provision
      )
    ) config.devices
  );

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

  # The mechanism entries (`{ config; references; }`, plugin.nix) naming `name`, searched
  # flatly across every plugin's own menu the same way `recipeModule` is and for the same
  # reason: at the point an output's `config` submodule is built, there is no owner type
  # to key the lookup by (ADR-0078). `outputAssertions` below is what actually enforces
  # the name belongs to *some* plugin's menu; this only finds the module to build the
  # ingredient shape.
  mechanismEntries =
    name: lib.concatMap (menu: lib.optional (menu ? ${name}) menu.${name}) (lib.attrValues mechanisms);

  mechanismModule = name: map (entry: entry.config) (mechanismEntries name);

  mechanismReferences = name: lib.concatMap (entry: entry.references) (mechanismEntries name);

  # The one plugin type whose menu publishes `name`, or `null` when none does (the
  # `outputAssertions` refusal below is what actually enforces that a name resolves).
  # This is the fact `manifest.Target.plugin` (core) dispatches an `outputs` target by --
  # every mechanism is owned by exactly one plugin (ADR-0078's naming rule: `<plugin>-
  # <mechanism>` for a mechanism a format plugin publishes, a bare name for one that is
  # its own plugin, e.g. `qrencode`) -- so the executable to run is never derived from
  # the mechanism string itself, only looked up here, the same way `ownerType` resolves a
  # group's recipe to a plugin rather than guessing from `group.recipe`'s spelling.
  mechanismOwner =
    name:
    let
      owners = lib.filter (type: mechanisms.${type} ? ${name}) (lib.attrNames mechanisms);
    in
    if owners == [ ] then null else lib.head owners;

  # A reference's value shape decides its cardinality -- a credential-reference option can
  # be `null`, a bare string, or a list/attrset of them, and nothing is declared about
  # which (ADR-0040). Duplicated from `eval.nix`'s copy of the same function rather than
  # threaded through `specialArgs`, for the reason `diagnosticNames` above already gives:
  # this one is a small, stable fact worth not adding another plumbing seam for.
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
      throw "mechanism reference resolved to a value of unsupported shape: ${toString value}";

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
          toString (
            map (member: member.name) (lib.filter (member: !(credentials ? ${member.name})) group.members)
          )
        }";
      }
      {
        # `materializedBy` (ADR-0042) is derived from the one type the members share, so
        # the members must agree on a type or there is nothing unambiguous to derive.
        assertion =
          !(lib.all (member: credentials ? ${member.name}) group.members)
          || lib.length (memberTypes group) <= 1;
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
        assertion =
          group.recipe == null || lib.elem group.recipe (lib.attrNames (recipes.${ownerType group} or { }));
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
        # ADR-0078: a mechanism no installed plugin publishes is unrepresentable rather
        # than checked, the same argument ADR-0048 makes for a group's `recipe`.
        assertion = mechanismOwner output.mechanism != null;
        message = "output '${name}' selects mechanism '${output.mechanism}', which no installed plugin publishes";
      }
      {
        assertion = lib.all declared output.inputs;
        message = "output '${name}' names, through its `config`, an artifact that is not declared: ${
          toString (lib.filter (input: !declared input) output.inputs)
        }";
      }
      {
        assertion = !cyclic name;
        message = "output '${name}' is part of a dependency cycle";
      }
    ]) config.outputs
  );

  # Two refusals belong here rather than in `landing.nix` itself, for the same reason a
  # group's `recipe` is checked here and not in the group submodule: both need to see
  # sibling declarations `landing.nix`'s own submodule never learns about -- every other
  # landing of the same credential, for the `generate-on-card` count, and the credential's
  # own `type`, to pick the right plugin's menu (ADR-0064, ADR-0065).
  landingAssertions = lib.concatLists (
    lib.mapAttrsToList (
      credentialName: perDevice:
      let
        declared = credentials ? ${credentialName};
        generateOnCardCount = lib.length (
          lib.filter (landing: landing.recipe == "generate-on-card") (lib.attrValues perDevice)
        );
      in
      lib.concatLists (
        lib.mapAttrsToList (deviceName: landing: [
          {
            assertion = declared;
            message = "landing '${credentialName}'.'${deviceName}' names credential '${credentialName}', which is not declared";
          }
          {
            assertion = lib.elem deviceName (lib.attrNames config.devices);
            message = "landing '${credentialName}'.'${deviceName}' names device '${deviceName}', which is not declared";
          }
          {
            assertion =
              !declared || lib.elem landing.recipe (landingRecipes.${credentials.${credentialName}.type} or [ ]);
            message = "landing '${credentialName}'.'${deviceName}' selects recipe '${landing.recipe}', which ${
              if !declared then
                "cannot be resolved against a plugin: '${credentialName}' is not declared"
              else
                "the '${credentials.${credentialName}.type}' plugin does not publish"
            }";
          }
          {
            # ADR-0065: generating on-card twice mints two different keys wearing one
            # name, breaking generations, the fingerprint comparison `probe` performs,
            # and every merged public file. The refusal names its remedy.
            assertion = landing.recipe != "generate-on-card" || generateOnCardCount <= 1;
            message = "landing '${credentialName}'.'${deviceName}' selects `generate-on-card`, but another landing of '${credentialName}' already does; material cannot leave a token it was generated on, so it cannot be on two -- use `copy-to-card` instead, and note that a vault copy makes '${credentialName}' `offline` rather than `hardware`";
          }
        ]) perDevice
      )
    ) landingsByCredential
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

    vault.retain = lib.mkOption {
      type = lib.types.ints.positive;
      default = 5;
      description = ''
        How many past vault generations `init`/`close`/`rekey` keep before pruning the
        oldest, never the current one. Enough history to recover from a bad close without
        asking the operator to plan ahead.
      '';
    };

    devices = lib.mkOption {
      default = { };
      description = "Hardware tokens credentials may name. Nothing is inferred from a device's name.";
      type = lib.types.attrsOf (
        lib.types.submodule {
          options = {
            meta.description = lib.mkOption {
              type = lib.types.str;
              default = "";
            };

            serial = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              description = "The token's serial, as the device plugin enumerates it. Public.";
            };

            provision = lib.mkOption {
              default = { };
              description = ''
                Declared per applet, and declared by presence (ADR-0054): a block here is
                the instruction to provision that applet -- PINs, PUK, retry counters,
                policies -- and omission is the instruction not to. There is no `false`.
              '';
              type = lib.types.attrsOf (
                lib.types.submodule {
                  # The applet's own policy fields (touch policy, retry counters, ...) are
                  # not cryptid's vocabulary to validate (ADR-0056/tooling.md) -- only
                  # `pins` and `transports`, cryptid's own escape hatches onto that policy,
                  # get typed options; anything else the applet understands passes through.
                  freeformType = lib.types.attrsOf lib.types.anything;

                  options = {
                    transports = lib.mkOption {
                      type = lib.types.listOf (lib.types.enum knownTransports);
                      default = [ ];
                      description = ''
                        Transports to disable for this applet, named explicitly. Never a
                        sweep (ADR-0055): disabling every transport a token has strands a
                        declared applet, and evaluation refuses that.
                      '';
                    };

                    pins = lib.mkOption {
                      default = { };
                      description = ''
                        One producer declaration per PIN-like value this applet needs
                        (ADR-0059): exactly one of `prompt` or `command`, no default.
                      '';
                      type = lib.types.attrsOf (
                        lib.types.submodule {
                          options = {
                            prompt = lib.mkOption {
                              type = lib.types.bool;
                              default = false;
                              description = "An operator-typed value, obtained interactively.";
                            };

                            command = lib.mkOption {
                              type = lib.types.nullOr (lib.types.listOf lib.types.str);
                              default = null;
                              description = ''
                                Argv, read from a pipe and shown verbatim in `plan`. Never
                                a shell string, so there is no implicit shell.
                              '';
                            };
                          };
                        }
                      );
                    };
                  };
                }
              );
            };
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
                  lib.types.coercedTo lib.types.str
                    (member: {
                      name = member;
                    })
                    (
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
        lib.types.submodule (
          { config, ... }:
          {
            options = {
              mechanism = lib.mkOption {
                type = lib.types.str;
                description = ''
                  The transformation, checked against a published menu (ADR-0078):
                  `pgp-paperkey`, `qrencode`, `age-encrypt`, ... Naming one no installed
                  plugin publishes is refused at evaluation.
                '';
              };

              config = lib.mkOption {
                type = lib.types.submoduleWith { modules = mechanismModule config.mechanism; };
                default = { };
                description = ''
                  The publishing plugin's own arguments, layered here the way a
                  credential's and a landing's already are (ADR-0037, ADR-0078).
                '';
              };

              plugin = lib.mkOption {
                type = lib.types.nullOr lib.types.str;
                internal = true;
                readOnly = true;
                default = mechanismOwner config.mechanism;
                description = ''
                  The one plugin type whose menu publishes `mechanism`, derived rather
                  than authored. `manifest.Target.plugin` (core) reads this to dispatch
                  an output to its owning plugin's executable -- `age-encrypt` runs
                  `cryptid-plugin-age`, not a package named after the mechanism itself
                  (ADR-0071 rules that package out on purpose). `null` only when
                  `mechanism` names nothing an installed plugin publishes, which
                  `outputAssertions` below refuses before this would ever be read.
                '';
              };

              inputs = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                internal = true;
                readOnly = true;
                default = lib.concatMap (path: referenceNames (lib.attrByPath path null config.config)) (
                  mechanismReferences config.mechanism
                );
                description = ''
                  Artifact references resolved out of `config`, per the publishing
                  mechanism's own `references` (ADR-0078). Derived, never authored.
                '';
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
        )
      );
    };

    settings = lib.mkOption {
      default = { };
      description = ''
        Operator-owned severity, governing cryptid's own `verify` findings only
        (ADR-0036/ADR-0073) -- never a wrapped tool's own stderr.
      '';
      type = lib.types.submodule {
        options = {
          warnings-as-errors = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = ''
              Promotes every `warning`-level finding (after any per-name override below)
              to a failing exit status, the way a `problem` finding already does.
              `--werror`/`--no-werror` override this per invocation in either direction.
            '';
          };

          diagnostics = lib.mkOption {
            default = { };
            description = ''
              Per-name level, overriding the level a finding of that name would otherwise
              carry. `off` suppresses it entirely. The name set is core's own and closed
              (ADR-0073); an unknown name is refused below rather than silently ignored.
            '';
            type = lib.types.attrsOf (
              lib.types.enum [
                "off"
                "debug"
                "info"
                "warn"
                "error"
              ]
            );
          };
        };
      };
    };

    assertions = lib.mkOption {
      type = lib.types.listOf lib.types.attrs;
      internal = true;
      default = [ ];
    };
  };

  config.assertions =
    landingAssertions
    ++ groupAssertions
    ++ outputAssertions
    ++ referenceAssertions
    ++ deviceAssertions
    ++ transportAssertions
    ++ pinProducerAssertions
    ++ diagnosticAssertions;
}
