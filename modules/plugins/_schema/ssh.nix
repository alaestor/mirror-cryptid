# The ssh credential plugin's schema module: capabilities, options, and validation assertions.
{
  diagnostics = [
    "ssh-group-materialization"
    "ssh-landing-nothing-recorded"
    "ssh-landing-unconfirmable"
    "ssh-landing-application-mismatch"
    "ssh-landing-algorithm-mismatch"
    "ssh-landing-scope-mismatch"
    "ssh-landing-public-mismatch"
    "ssh-landing-pending"
    "ssh-secret-material-missing"
    "ssh-algorithm-agrees"
    "ssh-piv-landing-nothing-recorded"
    "ssh-piv-landing-drift"
    "ssh-piv-landing-unconfirmed"
  ];
  credentialPayloads = {
    private = "key";
    public = "key.pub";
  };
  landingPayloads =
    landing:
    if landing.recipe == "copy-to-piv" then
      { public = "landing.json"; }
    else
      {
        secret = "key";
        public = "key.pub";
      };
  # SSH keys support both authentication and signing (e.g., git commit or payload signatures).
  purposes = [
    "authentication"
    "signing"
  ];

  credential =
    { lib, ... }:
    {
      options.algorithm = lib.mkOption {
        type = lib.types.enum [
          "ed25519"
          "ecdsa-p256"
          "mldsa44-ed25519"
        ];
        description = ''
          The concrete key algorithm, in OpenSSH's own vocabulary rather than a free
          string. Deliberately shorter than the format's full list: `rsa` and `dsa` are
          absent because nothing here wants to mint them, `mldsa44-ed25519` is OpenSSH's
          file-backed post-quantum hybrid signature algorithm, and the `-sk` variants
          (`ed25519-sk`, `ecdsa-sk`) are hardware-backed and declared on a landing
          instead. Only this plugin interprets it -- equality across two curve names is a
          coincidence of spelling, not compatibility.
        '';
      };
    };

  # No `references`: an SSH key names no other credential.

  recipes.grant-usable = { };

  # FIDO2 cannot import (there is no "write this exact private key" operation `ssh-keygen
  # -sk` exposes). PIV can import, under its own concrete recipe.
  landingRecipes = [
    "generate-on-card"
    "copy-to-piv"
  ];

  landingResources =
    { landing, ... }:
    if landing.recipe == "copy-to-piv" && landing.config.slot != null then
      [
        {
          applet = "piv";
          slot = landing.config.slot;
        }
      ]
    else if
      landing.recipe == "generate-on-card"
      && landing.config.discoverable == true
      && landing.config.application != null
    then
      [
        {
          applet = "fido2";
          application = landing.config.application;
        }
      ]
    else
      [ ];

  # `ssh-keygen -sk` and `ykman piv` option vocabularies.
  landing =
    { lib, ... }:
    {
      options.discoverable = lib.mkOption {
        type = lib.types.nullOr lib.types.bool;
        default = null;
        description = ''
          Whether the credential handle is stored on the authenticator (`-O resident`).
          Mandatory, no default: with it, `ssh-keygen -K` can regenerate the stub from the
          token; without it, the stub on disk is the only copy of the handle, and losing it
          makes the key unreachable with the token in hand.
        '';
      };

      options.application = lib.mkOption {
        type = lib.types.nullOr (lib.types.strMatching "ssh:[^[:space:]]*");
        default = null;
        description = ''
          The FIDO2 application string. Must begin with `ssh:` with no whitespace -- what
          lets `ssh-keygen -K` keep multiple resident credentials distinct. Mandatory, no default.
        '';
      };

      options.verifyRequired = lib.mkOption {
        type = lib.types.nullOr lib.types.bool;
        default = null;
        description = ''
          `-O verify-required`: a PIN per signature, not a touch. Kept distinct from
          `touchRequired` -- conflating the two would make the drumbeat's announcement lie
          about what the operator is about to spend.
        '';
      };

      options.touchRequired = lib.mkOption {
        type = lib.types.nullOr lib.types.bool;
        default = null;
        description = ''
          Whether a touch is required per signature. Mandatory, no default, and distinct
          from `verifyRequired` for the same reason that option's description gives.
        '';
      };

      options.slot = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.enum [
            "9a"
            "9c"
            "9d"
            "9e"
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
          ]
        );
        default = null;
      };
      options.pinPolicy = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.enum [
            "once"
            "always"
            "never"
          ]
        );
        default = null;
      };
      options.touchPolicy = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.enum [
            "never"
            "always"
            "cached"
          ]
        );
        default = null;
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
    {
      config.assertions =
        lib.concatLists (
          lib.mapAttrsToList (
            name: credential:
            if credential.type != "ssh" then
              [ ]
            else
              [
                {
                  assertion = credential.policy.maxExposure != "host-resident";
                  message = "SSH credential '${name}' cannot declare maxExposure = \"host-resident\"; use \"offline\" or \"hardware\"";
                }
              ]
          ) credentials
        )
        ++ lib.concatLists (
          lib.mapAttrsToList (
            credential: landings:
            if !(credentials ? ${credential}) || credentials.${credential}.type != "ssh" then
              [ ]
            else
              lib.concatLists (
                lib.mapAttrsToList (
                  device: landing:
                  let
                    landingConfig = landing.config;
                    fido = [
                      landingConfig.discoverable
                      landingConfig.application
                      landingConfig.verifyRequired
                      landingConfig.touchRequired
                    ];
                    piv = [
                      landingConfig.slot
                      landingConfig.pinPolicy
                      landingConfig.touchPolicy
                    ];
                    complete = lib.all (value: value != null);
                    empty = lib.all (value: value == null);
                    serial = config.devices.${device}.serial or null;
                    algorithm = credentials.${credential}.config.algorithm;
                    purpose = credentials.${credential}.purpose;
                    maxExposure = credentials.${credential}.policy.maxExposure;
                  in
                  [
                    {
                      assertion = landing.recipe != "generate-on-card" || purpose == "authentication";
                      message = "SSH FIDO2 landing '${credential}'.'${device}' requires purpose = \"authentication\" (got '${purpose}')";
                    }
                    {
                      assertion = landing.recipe != "generate-on-card" || maxExposure == "hardware";
                      message = "SSH FIDO2 landing '${credential}'.'${device}' requires maxExposure = \"hardware\" (got '${maxExposure}')";
                    }
                    {
                      assertion = landing.recipe != "generate-on-card" || (serial != null && serial != "");
                      message = "SSH FIDO2 landing '${credential}'.'${device}' requires a device serial";
                    }
                    {
                      assertion =
                        landing.recipe != "generate-on-card"
                        || lib.elem algorithm [
                          "ed25519"
                          "ecdsa-p256"
                        ];
                      message = "SSH FIDO2 landing '${credential}'.'${device}' does not support algorithm '${algorithm}'; FIDO2 supports only ed25519 and ecdsa-p256";
                    }
                    {
                      assertion = landing.recipe != "generate-on-card" || (complete fido && empty piv);
                      message = "SSH FIDO2 landing '${credential}'.'${device}' requires only discoverable, application, verifyRequired, and touchRequired";
                    }
                    {
                      assertion = landing.recipe != "copy-to-piv" || purpose == "signing";
                      message = "SSH PIV landing '${credential}'.'${device}' requires purpose = \"signing\" (got '${purpose}')";
                    }
                    {
                      assertion = landing.recipe != "copy-to-piv" || maxExposure == "hardware";
                      message = "SSH PIV landing '${credential}'.'${device}' requires maxExposure = \"hardware\" (got '${maxExposure}')";
                    }
                    {
                      assertion = landing.recipe != "copy-to-piv" || algorithm == "ecdsa-p256";
                      message = "SSH PIV landing '${credential}'.'${device}' does not support algorithm '${algorithm}'; PIV supports only ecdsa-p256";
                    }
                    {
                      assertion = landing.recipe != "copy-to-piv" || (complete piv && empty fido);
                      message = "SSH PIV landing '${credential}'.'${device}' requires only slot, pinPolicy, and touchPolicy";
                    }
                  ]
                ) landings
              )
          ) landingsByCredential
        );
    };
}
