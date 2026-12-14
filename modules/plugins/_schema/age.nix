# The age credential plugin's schema module: capabilities, options, and validation assertions.
{
  diagnostics = [
    "age-group-materialization"
    "age-landing-unrecorded"
    "age-landing-orphaned"
    "age-landing-vanished"
    "age-landing-mismatch"
    "age-landing-matches"
    "age-attestation-unavailable"
    "age-pin-policy-drift"
    "age-touch-policy-drift"
    "age-type-drift"
    "age-slot-unreadable"
    "age-recipient-empty"
    "age-secret-material-missing"
    "age-algorithm-agrees"
    "age-encrypt-currency"
  ];
  credentialPayloads = {
    private = "identity.txt";
    public = "recipient.txt";
  };
  landingPayloads = _: {
    secret = "identity.txt";
    public = "recipient.txt";
  };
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
          string: the format defines exactly these values, so recording them as an enum
          records a fact rather than a preference, and a typo becomes a Nix refusal
          instead of a runtime one. Only this plugin interprets it -- equality across two
          curve names is a coincidence of spelling, not compatibility.
        '';
      };
    };

  # No `references`: age credentials do not reference other credentials.

  recipes.mutually-encryptable = { };

  mechanisms.age-encrypt = {
    derived = true;
    payload = "sealed.age";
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

  # `age-plugin-yubikey` exposes no "write this exact private key" operation, so unlike
  # `pgp`, only the one origin exists to publish. The limit is the tool's and not PIV's --
  # `ykman piv keys import` writes a chosen key into a slot -- so this is revisitable if age
  # ever grows an import path, rather than closed off by the applet.
  landingRecipes = [ "generate-on-card" ];

  landingResources = { landing, ... }: [
    {
      applet = "piv";
      slot = landing.config.slot;
    }
  ];

  # `age-plugin-yubikey` flags (from `--help` in 0.6.0): `--slot`, `--type {tag,tagpq}`,
  # `--pin-policy {always,once,never}`, and `--touch-policy {always,cached,never}`.
  # None have defaults here.
  landing =
    { lib, ... }:
    {
      options.type = lib.mkOption {
        type = lib.types.enum [
          "tag"
          "tagpq"
        ];
        description = ''
          `age-plugin-yubikey --type` for this slot: `tag` (classic P-256) or `tagpq`
          (hybrid ML-KEM-768 + P-256). Under `tagpq`, the ML-KEM-768 seed is AES-256-GCM
          sealed under the PIN-gated PIV Iris key (`0x5FC121`) when `pinPolicy` is `"once"`
          or `"always"`, and stored unencrypted (`kind = 0`) in publicly readable PIV data
          (`0x5FA100 | slot`) when `pinPolicy = "never"`.
          Mandatory, no default -- the choice governs both the security posture and which
          software recipients this landing can share a `mutually-encryptable` group with.
        '';
      };

      options.slot = lib.mkOption {
        # PIV's twenty retired key slots (`0x82`-`0x95`), spelled as two lowercase hex digits.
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
          `age-plugin-yubikey --touch-policy` for this slot. Mandatory, no
          default, for the same reason `pinPolicy` has none.
        '';
      };
    };

  schema =
    {
      lib,
      config,
      credentials,
      credentialOf,
      exposureRank,
      landingsByCredential,
      ...
    }:
    {
      config.assertions =
        lib.concatLists (
          lib.mapAttrsToList (
            credential: landings:
            if !(credentials ? ${credential}) || credentials.${credential}.type != "age" then
              [ ]
            else
              lib.concatLists (
                lib.mapAttrsToList (
                  device: landing:
                  let
                    algorithm = credentials.${credential}.config.algorithm;
                    landingType = landing.config.type;
                    agrees =
                      (algorithm == "x25519" && landingType == "tag")
                      || (algorithm == "mlkem768x25519" && landingType == "tagpq");
                  in
                  [
                    {
                      assertion = agrees;
                      message = "age landing '${credential}'.'${device}' type '${landingType}' disagrees with credential algorithm '${algorithm}' (x25519 pairs with tag; mlkem768x25519 pairs with tagpq)";
                    }
                  ]
                ) landings
              )
          ) landingsByCredential
        )
        ++ lib.concatLists (
          lib.mapAttrsToList (
            name: group:
            let
              members = lib.filter (member: credentials ? ${credentialOf member.name}) group.members;
              ageMembers = lib.all (member: credentials.${credentialOf member.name}.type == "age") members;
              stanzaFamily =
                cred:
                let
                  onCardLandings = lib.filter (landing: landing.recipe == "generate-on-card") (
                    lib.attrValues (landingsByCredential.${cred} or { })
                  );
                in
                if onCardLandings != [ ] then
                  if (lib.head onCardLandings).config.type == "tagpq" then "post-quantum" else "classic"
                else if credentials.${cred}.config.algorithm == "x25519" then
                  "classic"
                else
                  "post-quantum";
              stanzaFamilies = lib.unique (map (member: stanzaFamily (credentialOf member.name)) members);
            in
            [
              {
                assertion = members != group.members || !ageMembers || lib.length stanzaFamilies <= 1;
                message = "group '${name}' requires mutual encryptability, but its members record incompatible algorithms: ${toString stanzaFamilies}";
              }
            ]
          ) config.groups
        )
        ++ lib.concatLists (
          lib.mapAttrsToList (
            name: output:
            let
              # `config.recipients` names either a declared group or a public age artifact.
              recipientsName = output.config.recipients or null;
              recipientCredential = lib.removeSuffix ".public" recipientsName;

              recipients =
                if config.groups ? ${recipientsName} then
                  map (member: credentialOf member.name) config.groups.${recipientsName}.members
                else
                  [ recipientCredential ];
              material = output.config.material;
              exposure = credName: credentials.${credName}.policy.maxExposure or null;
              strictestExposure =
                visited: item:
                if lib.hasSuffix ".private" item then
                  exposure (credentialOf item)
                else if
                  !(lib.elem item visited) && config.outputs ? ${item} && config.outputs.${item}.class == "secret"
                then
                  let
                    candidates = lib.filter (e: e != null) (
                      map (strictestExposure (visited ++ [ item ])) config.outputs.${item}.inputs
                    );
                  in
                  if candidates == [ ] then
                    null
                  else
                    lib.foldl' (
                      best: next: if exposureRank.${next} < exposureRank.${best} then next else best
                    ) (lib.head candidates) (lib.tail candidates)
                else
                  null;
              materialExposure = strictestExposure [ ] material;
              tooExposed = lib.filter (
                name:
                let
                  recipientExposure = exposure name;
                in
                materialExposure != null
                && recipientExposure != null
                && exposureRank.${recipientExposure} > exposureRank.${materialExposure}
              ) recipients;

              openable =
                if config.groups ? ${recipientsName} then
                  lib.any (
                    member:
                    (credentials.${credentialOf member.name}.policy.maxExposure or "host-resident") != "host-resident"
                  ) config.groups.${recipientsName}.members
                else if credentials ? ${recipientCredential} then
                  credentials.${recipientCredential}.policy.maxExposure != "host-resident"
                else
                  # Names nothing declared; `outputAssertions` handles rejecting undeclared references.
                  true;
            in
            [
              {
                assertion =
                  output.mechanism != "age-encrypt"
                  || (
                    config.groups ? ${recipientsName}
                    && config.groups.${recipientsName}.class == "public"
                    && config.groups.${recipientsName}.members != [ ]
                    && lib.all (
                      member:
                      let
                        credential = lib.removeSuffix ".public" member.name;
                      in
                      credentials ? ${credential} && credentials.${credential}.type == "age"
                    ) config.groups.${recipientsName}.members
                  )
                  || (
                    lib.hasSuffix ".public" recipientsName
                    && credentials ? ${recipientCredential}
                    && credentials.${recipientCredential}.type == "age"
                  );
                message = "output '${name}' using age-encrypt requires an age group or .public age recipient artifact";
              }
              {
                assertion = output.mechanism != "age-encrypt" || openable;
                message = "output '${name}' seals to '${toString recipientsName}', which names no recipient the operator can open -- every member is host-resident";
              }
              {
                assertion = output.mechanism != "age-encrypt" || tooExposed == [ ];
                message = "output '${name}' gives recipients more access than '${material}' allows: ${toString tooExposed}";
              }
            ]
          ) config.outputs
        );
    };
}
