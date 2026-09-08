# The ssh credential plugin's schema module: what it can do, and what it adds to the
{
  # An SSH key authenticates. It signs to do it, but `signing` in cryptid's vocabulary is
  purposes = [ "authentication" ];

  credential =
    { lib, ... }:
    {
      options.algorithm = lib.mkOption {
        type = lib.types.enum [
          "ed25519"
          "ecdsa-p256"
        ];
        description = ''
          The concrete key algorithm, in OpenSSH's own vocabulary rather than a free
          string. Deliberately shorter than the format's full list: `rsa` and `dsa` are
          absent because nothing here wants to mint them, and the `-sk` variants
          (`ed25519-sk`, `ecdsa-sk`) are hardware and arrive with
          plan/09-hardware-credentials. Only this plugin interprets it -- equality across
          two curve names is a coincidence of spelling, not compatibility (ADR-0038).
        '';
      };
    };

  # No `references`: an SSH key names no other credential. A certificate would -- it names

  recipes.grant-usable = { };

  # FIDO2 cannot import (there is no "write this exact private key" operation `ssh-keygen
  # -sk` exposes), so unlike `pgp`, only the one origin exists to publish.
  landingRecipes = [ "generate-on-card" ];

  # `ssh-keygen -sk`'s own flag vocabulary: `-O resident`, `-O application=`, `-O
  landing =
    { lib, ... }:
    {
      options.discoverable = lib.mkOption {
        type = lib.types.bool;
        description = ''
          Whether the credential handle is stored on the authenticator (`-O resident`).
          Mandatory, no default: with it, `ssh-keygen -K` can regenerate the stub from the
          token; without it, the stub on disk is the only copy of the handle, and losing it
          makes the key unreachable with the token in hand (ADR-0065).
        '';
      };

      options.application = lib.mkOption {
        type = lib.types.strMatching "ssh:.*";
        description = ''
          The FIDO2 application string. Must begin with `ssh:` -- what lets `ssh-keygen -K`
          keep multiple resident credentials distinct. Mandatory, no default.
        '';
      };

      options.verifyRequired = lib.mkOption {
        type = lib.types.bool;
        description = ''
          `-O verify-required`: a PIN per signature, not a touch. Kept distinct from
          `touchRequired` -- conflating the two would make the drumbeat's announcement lie
          about what the operator is about to spend.
        '';
      };

      options.touchRequired = lib.mkOption {
        type = lib.types.bool;
        description = ''
          Whether a touch is required per signature. Mandatory, no default, and distinct
          from `verifyRequired` for the same reason that option's description gives.
        '';
      };
    };

  schema = { };
}
