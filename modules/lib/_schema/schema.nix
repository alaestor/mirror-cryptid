# Top-level declaration language and cross-target assertions.
{
  lib,
  config,
  credentials,
  credentialOf,
  exposureRank,
  vaultProviders,
  credentialEdges,
  recipes,
  mechanisms,
  landingsByCredential,
  landingRecipes,
  rawDevices ? { },
  pluginDiagnostics ? [ ],
  ...
}:
let
  helpers = import ./helpers.nix { inherit lib; };
  inherit (helpers) isPayloadFilename isArtifactName;

  declaredNameAssertions = lib.concatLists (
    lib.mapAttrsToList
      (
        kind: declarations:
        map (name: {
          assertion = isArtifactName name;
          message = "${kind} '${name}' is not a usable artifact name";
        }) (lib.attrNames declarations)
      )
      {
        credential = credentials;
        device = config.devices;
        group = config.groups;
        identity = config.identities;
        output = config.outputs;
      }
  );

  diagnosticNames = [
    "metadata-unreadable"
    "landing-not-observable"
    "vault-closed-unreadable"
    "declared-exists"
    "vault-closed-secret-unread"
    "secret-outside-vault"
    "stale-landing"
    "probe-requires-interaction"
    "rotation-overdue"
    "yubikey-vault-closed-unreadable"
    "yubikey-provision-matches"
    "yubikey-materialization-unprovisioned"
    "yubikey-materialization-missing"
    "yubikey-materialization"
  ]
  ++ pluginDiagnostics;

  diagnosticAssertions = lib.mapAttrsToList (name: _: {
    assertion = lib.elem name diagnosticNames;
    message = "settings.diagnostics.'${name}' names a diagnostic cryptid does not have; known names are: ${toString diagnosticNames}";
  }) config.settings.diagnostics;

  knownTransports = [
    "nfc"
    "usb"
  ];

  deviceAssertions = lib.concatLists (
    lib.mapAttrsToList (
      device: declaration:
      lib.concatLists (
        lib.mapAttrsToList (applet: raw: [
          {
            assertion = lib.elem applet [
              "openpgp"
              "piv"
            ];
            message = "device '${device}' cannot provision unsupported applet '${applet}'";
          }
          {
            assertion = raw != { };
            message = "device '${device}' declares provision.${applet} empty; say what to provision, or omit it";
          }
        ]) (declaration.provision or { })
      )
      ++ lib.optional ((declaration.provision or { }) != { }) {
        assertion = isPayloadFilename "${device}.env";
        message = "device '${device}' materialization output must be a single nonreserved filename";
      }
    ) rawDevices
  );

  transportAssertions = lib.concatLists (
    lib.mapAttrsToList (
      device: declaration:
      [
        {
          assertion =
            declaration.serial == null
            || (
              builtins.stringLength declaration.serial <= 10
              && lib.toInt declaration.serial >= 0
              && lib.toInt declaration.serial <= 4294967295
            );
          message = "device '${device}' serial '${toString declaration.serial}' must be a 32-bit unsigned decimal integer (0..4294967295)";
        }
      ]
      ++ lib.mapAttrsToList (applet: settings: {
        assertion = settings.transports == [ ];
        message = "device '${device}' provision.${applet}.transports is unsupported; configure transport policy explicitly outside cryptid";
      }) declaration.provision
    ) config.devices
  );

  retryAssertions = lib.concatLists (
    lib.mapAttrsToList (
      device: declaration:
      lib.mapAttrsToList (applet: settings: {
        assertion =
          settings.retries == { }
          || (
            if applet == "openpgp" then
              lib.attrNames settings.retries == [
                "admin"
                "reset"
                "user"
              ]
              && lib.all (n: n >= 1 && n <= 99) (lib.attrValues settings.retries)
              && lib.all (role: builtins.hasAttr role settings.pins) [
                "admin"
                "user"
              ]
            else if applet == "piv" then
              lib.attrNames settings.retries == [
                "pin"
                "puk"
              ]
              && lib.all (n: n >= 1 && n <= 255) (lib.attrValues settings.retries)
              && lib.all (role: builtins.hasAttr role settings.pins) [
                "pin"
                "puk"
                "management-key"
              ]
            else
              false
          );
        message = "device '${device}' provision.${applet}.retries requires all retry roles and PIN producers: OpenPGP user/reset/admin 1..99, or PIV pin/puk 1..255";
      }) declaration.provision
    ) config.devices
  );

  knownPinRoles = {
    openpgp = [
      "admin"
      "user"
    ];
    piv = [
      "management-key"
      "pin"
      "puk"
    ];
  };

  # Each provisioned applet must declare every required PIN role with exactly one producer.
  pinProducerAssertions = lib.concatLists (
    lib.mapAttrsToList (
      device: declaration:
      lib.concatLists (
        lib.mapAttrsToList (
          applet: settings:
          [
            {
              assertion = settings.pins != { };
              message = "device '${device}' provision.${applet} must declare at least one PIN producer";
            }
          ]
          ++ lib.optional (knownPinRoles ? ${applet}) {
            assertion = lib.all (role: builtins.hasAttr role settings.pins) knownPinRoles.${applet};
            message = "device '${device}' provision.${applet}.pins must declare every ${applet} PIN role (${
              toString knownPinRoles.${applet}
            }) so no factory-default secret remains on hardware";
          }
          ++ lib.concatLists (
            lib.mapAttrsToList (
              pin: producer:
              lib.optional (knownPinRoles ? ${applet}) {
                assertion = lib.elem pin knownPinRoles.${applet};
                message = "device '${device}' provision.${applet}.pins.${pin} is not a known ${applet} PIN role; expected one of: ${
                  toString knownPinRoles.${applet}
                }";
              }
              ++ [
                {
                  assertion = producer.prompt != (producer.command != null);
                  message =
                    if producer.prompt && producer.command != null then
                      "device '${device}' provision.${applet}.pins.${pin} declares both `prompt` and `command`; declare exactly one"
                    else
                      "device '${device}' provision.${applet}.pins.${pin} names no producer; declare exactly one of `prompt` or `command`";
                }
              ]
            ) settings.pins
          )
        ) declaration.provision
      )
    ) config.devices
  );

  generatedOnCard = helpers.generatedOnCard landingsByCredential;

  isCredentialArtifact =
    name:
    credentials ? ${credentialOf name}
    && credentialOf name != name
    && (lib.hasSuffix ".public" name || !generatedOnCard (credentialOf name));

  landingNames = lib.concatMap (
    credential:
    map (device: "${credential}/${device}") (lib.attrNames landingsByCredential.${credential})
  ) (lib.attrNames landingsByCredential);

  landingSelectors = lib.concatMap (name: [
    name
    "${name}.secret"
    "${name}.public"
  ]) landingNames;

  artifactNameAssertions = lib.concatMap (
    credential:
    map
      (side: {
        assertion =
          let
            name = "${credential}.${side}";
          in
          !(
            credentials ? ${name}
            || config.groups ? ${name}
            || config.outputs ? ${name}
            || lib.elem name landingNames
          );
        message = "credential '${credential}' has an artifact name '${credential}.${side}' already used by another declaration";
      })
      [
        "private"
        "public"
      ]
  ) (lib.attrNames credentials);

  memberTypes =
    group: lib.unique (map (member: credentials.${credentialOf member.name}.type) group.members);

  # The single credential type a group's declared members share, or `null` if undeclared or mixed.
  ownerType =
    group:
    let
      declared = lib.filter (member: isCredentialArtifact member.name) group.members;
      types = lib.unique (map (member: credentials.${credentialOf member.name}.type) declared);
    in
    if declared == [ ] || lib.length types != 1 then null else lib.head types;

  # Look up a recipe module by name across every plugin's menu.
  recipeModule =
    name:
    if name == null then
      [ ]
    else
      lib.concatMap (menu: lib.optional (menu ? ${name}) menu.${name}) (lib.attrValues recipes);

  # Collect all mechanism entries (`{ config; references; }`) matching `name` across plugin menus.
  mechanismEntries =
    name: lib.concatMap (menu: lib.optional (menu ? ${name}) menu.${name}) (lib.attrValues mechanisms);

  mechanismModule = name: map (entry: entry.config) (mechanismEntries name);

  mechanismReferences = name: lib.concatMap (entry: entry.references) (mechanismEntries name);

  # The one plugin type whose menu publishes `name`, or `null` when none does (the
  # `outputAssertions` refusal below enforces that every mechanism resolves).
  # `manifest.Target.plugin` dispatches an `outputs` target using this owner plugin.
  mechanismOwner =
    name:
    let
      owners = lib.filter (type: mechanisms.${type} ? ${name}) (lib.attrNames mechanisms);
    in
    if owners == [ ] then null else lib.head owners;

  referenceNames = helpers.referenceNames "mechanism";

  declared = name: isCredentialArtifact name || config.groups ? ${name} || config.outputs ? ${name};

  # Outputs depend on inputs, groups on members, and credentials on plugin references.
  edgesOf =
    name:
    if config.outputs ? ${name} then
      config.outputs.${name}.inputs
    else if config.groups ? ${name} then
      map (member: member.name) config.groups.${name}.members
    else if credentialEdges ? ${name} then
      credentialEdges.${name}
    else
      [ ];

  producers =
    name:
    lib.filter
      (input: config.outputs ? ${input} || config.groups ? ${input} || credentialEdges ? ${input})
      (
        map (input: if credentials ? ${credentialOf input} then credentialOf input else input) (
          edgesOf name
        )
      );

  reachable =
    seen: name:
    if lib.elem name seen then seen else lib.foldl' reachable (seen ++ [ name ]) (producers name);

  cyclic = name: lib.any (start: lib.elem name (reachable [ ] start)) (producers name);

  groupAssertions = lib.concatLists (
    lib.mapAttrsToList (name: group: [
      {
        assertion = group.members != [ ];
        message = "group '${name}' must name at least one member";
      }
      {
        assertion = lib.all (member: isCredentialArtifact member.name) group.members;
        message = "group '${name}' must name declared credential artifacts: ${
          toString (
            map (member: member.name) (lib.filter (member: !(isCredentialArtifact member.name)) group.members)
          )
        }";
      }
      {
        assertion = lib.all (member: lib.hasSuffix ".public" member.name) group.members;
        message = "group '${name}' consumes public material; every member must name a .public artifact";
      }
      {
        assertion =
          !(lib.all (member: isCredentialArtifact member.name) group.members)
          || lib.length (memberTypes group) <= 1;
        message = "group '${name}' has no unambiguous materializer: its members mix credential types: ${toString (memberTypes group)}";
      }
      {
        assertion =
          !(lib.all (member: isCredentialArtifact member.name) group.members)
          || group.policy.max-exposure == null
          || lib.all (
            member:
            exposureRank.${credentials.${credentialOf member.name}.policy.maxExposure}
            <= exposureRank.${group.policy.max-exposure}
          ) group.members;
        message = "group '${name}' allows at most '${toString group.policy.max-exposure}' exposure, but a member exceeds it";
      }
      {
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
        assertion = mechanismOwner output.mechanism != null;
        message = "output '${name}' selects mechanism '${output.mechanism}', which no installed plugin publishes";
      }
      {
        assertion = output.inputs != [ ];
        message = "output '${name}' must name at least one input";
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

  # Cross-declaration landing refusals live here rather than `landing.nix` because they inspect multiple credentials and devices.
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
            assertion =
              lib.all
                (
                  name:
                  !(
                    credentials ? ${name}
                    || isCredentialArtifact name
                    || config.groups ? ${name}
                    || config.outputs ? ${name}
                  )
                  && lib.length (lib.filter (candidate: candidate == name) landingSelectors) == 1
                )
                [
                  "${credentialName}/${deviceName}"
                  "${credentialName}/${deviceName}.secret"
                  "${credentialName}/${deviceName}.public"
                ];
            message = "landing '${credentialName}'.'${deviceName}' has a name already used by another declaration";
          }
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
            assertion = landing.recipe != "generate-on-card" || generateOnCardCount <= 1;
            message = "landing '${credentialName}'.'${deviceName}' selects `generate-on-card`, but another landing of '${credentialName}' already does";
          }

          {
            assertion = generateOnCardCount == 0 || lib.length (lib.attrNames perDevice) == 1;
            message = "credential '${credentialName}' is generated on card and cannot have another landing because its private material is not extractable";
          }

          {
            assertion = !declared || credentials.${credentialName}.policy.maxExposure != "offline";
            message = "landing '${credentialName}'.'${deviceName}' reaches hardware, but credential policy permits only offline private material";
          }
        ]) perDevice
      )
    ) landingsByCredential
  );

  # Folded into the same dependency graph as outputs so cycles through credentials are refused.
  referenceAssertions = lib.concatLists (
    lib.mapAttrsToList (
      name: edges:
      let
        # A generated PGP subkey's `certifiedBy` names its co-resident primary as
        # a dependency, not a vault artifact. The PGP plugin checks co-residency.
        isValidEdge =
          edge:
          declared edge
          || (
            generatedOnCard name
            && lib.hasSuffix ".private" edge
            && credentials ? ${credentialOf edge}
            && generatedOnCard (credentialOf edge)
          );
      in
      [
        {
          assertion = lib.all isValidEdge edges;
          message = "credential '${name}' has a reference naming an artifact that is not declared: ${
            toString (lib.filter (edge: !isValidEdge edge) edges)
          }";
        }
        {
          assertion = !cyclic name;
          message = "credential '${name}' is part of a dependency cycle";
        }
      ]
    ) credentialEdges
  );
in
{
  options = {
    schemaVersion = lib.mkOption {
      type = lib.types.enum [ 1 ];
      description = ''
        The schema's version. Mandatory with no default; migration is deliberately not
        designed until a second version exists to migrate from.
      '';
    };

    vault.provider = lib.mkOption {
      type = lib.types.enum vaultProviders;
      description = ''
        Which vault backend holds the secret material. The enum is the set of backends this
        build was composed with.
      '';
    };

    vault.retain = lib.mkOption {
      type = lib.types.ints.positive;
      default = 5;
      description = ''
        How many past vault generations `init`/`close`/`rekey` keep before deleting the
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
              type = lib.types.nullOr (lib.types.strMatching "[0-9]+");
              default = null;
              apply = helpers.normalizeSerial;
              description = "The token's decimal serial, as the device plugin enumerates it. Public.";
            };

            provision = lib.mkOption {
              default = { };
              description = ''
                Declared per applet, and declared by presence: a block here is
                the instruction to provision that applet's PINs, PUK, and management key.
                Retry limits may be set during initial provisioning. Omission
                means do not provision. There is no `false`.
              '';
              type = lib.types.attrsOf (
                lib.types.submodule {
                  options = {
                    retries = lib.mkOption {
                      type = lib.types.attrsOf lib.types.int;
                      default = { };
                      description = ''
                        Initial retry limits: OpenPGP user/reset/admin (1..99), or
                        PIV pin/puk (1..255). Supply every limit and PIN producer.
                        Set after reset and before replacement secrets. Rotations
                        preserve recorded limits and refuse policy changes.
                      '';
                    };
                    transports = lib.mkOption {
                      type = lib.types.listOf (lib.types.enum knownTransports);
                      default = [ ];
                      description = ''
                        Reserved for transport policy. Nonempty declarations are
                        refused because Cryptid cannot enforce them yet.
                      '';
                    };

                    pins = lib.mkOption {
                      default = { };
                      description = ''
                        One producer declaration per PIN-like value this applet needs:
                        exactly one of `prompt` or `command`, no default.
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
                              type = lib.types.nullOr (
                                lib.types.addCheck (lib.types.listOf lib.types.str) (argv: argv != [ ] && builtins.head argv != "")
                              );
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
        to every credential that names it, uniformly for every command.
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
                  The published recipe this group materializes by: an
                  operation the owning plugin performs on its members to produce this
                  group's output together with a proof that the output is what it
                  claims. Naming one no plugin publishes, or one belonging to a plugin
                  other than the members' own, is refused at evaluation -- the menu
                  lives in the plugin's schema module and nowhere else, so this is
                  unrepresentable rather than checked, the same argument the `type` enum
                  one level down makes. `null` is a group with no proof to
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
                type = lib.types.addCheck lib.types.str isPayloadFilename;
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
                  The transformation, checked against a published menu:
                  `pgp-revoke`, `pgp-certify`, `age-encrypt`, ... Naming one no installed
                  plugin publishes is refused at evaluation.
                '';
              };

              config = lib.mkOption {
                type = lib.types.submoduleWith { modules = mechanismModule config.mechanism; };
                default = { };
                description = ''
                  The publishing plugin's own arguments, layered here the way a
                  credential's and a landing's already are.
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
                  `cryptid-plugin-age`, not a package named after the mechanism itself,
                  which is deliberately ruled out. `null` only when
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
                  mechanism's own `references`. Derived, never authored.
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
        Operator-owned severity, governing cryptid's own `verify` findings only -- never a
        wrapped tool's own stderr.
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
              Per-name level for a diagnostic that found something. A check that passed
              keeps its `ok` level, so softening a diagnostic does not make its successes
              shout; `off` suppresses the name entirely, passing checks included. The name
              set is core's own and closed: an unknown name is refused below rather than
              silently ignored.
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
    declaredNameAssertions
    ++ artifactNameAssertions
    ++ landingAssertions
    ++ groupAssertions
    ++ outputAssertions
    ++ referenceAssertions
    ++ deviceAssertions
    ++ transportAssertions
    ++ retryAssertions
    ++ pinProducerAssertions
    ++ diagnosticAssertions;
}
