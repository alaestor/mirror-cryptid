# The ssh credential plugin's schema module: what it can do, and what it adds to the
# declaration language. A file rather than an inline attrset for the same reason pgp.nix
# and age.nix are: the runtime schema evaluator names composed plugins by path (see
# modules/core/package.nix).
{
  # An SSH key authenticates. It signs to do it, but `signing` in cryptid's vocabulary is
  # signing *documents* -- and this plugin will not mint a key for that, because a key
  # whose signatures a host accepts as a login is not one to hand arbitrary payloads to.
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
  # the CA that signed it -- which is one of the things certificates would change here, and
  # is why they are not implemented yet.

  # `grant-usable` (ADR-0048): a group that selects it materializes an `authorized_keys`
  # file whose every grant is one its member can actually use, proved by each member's own
  # signature round trip rather than a joint operation. Deliberately not named
  # `mutually-encryptable` -- an SSH authentication key has no encryption mode at all, so
  # that question is unanswerable here rather than false, and naming a different recipe is
  # what makes `recipe = "mutually-encryptable"` refused at evaluation time for this
  # plugin: `mutually-encryptable` simply is not on this menu. Takes its members
  # unqualified -- there is nothing to qualify a grant with yet (the `authorized_keys`
  # option vocabulary -- `command=`, `restrict`, `from=` -- is its own task, per
  # ADR-0048's caveat) -- so the module is empty.
  recipes.grant-usable = { };

  # FIDO2 cannot import (there is no "write this exact private key" operation `ssh-keygen
  # -sk` exposes), so unlike `pgp`, only the one origin exists to publish.
  landingRecipes = [ "generate-on-card" ];

  # `ssh-keygen -sk`'s own flag vocabulary: `-O resident`, `-O application=`, `-O
  # verify-required`. No live tool to verify these against (FIDO2 applet state is
  # uncoverable even in the tier-two rig, per ADR-0052 and this task's own caution above),
  # but the flag *names* are standard, documented `ssh-keygen` behavior, safe to encode
  # without hardware. Unlike `pgp`/`age`, this plugin has no applet-native touch-policy
  # vocabulary to borrow (there is no `Off`/`On`/`Fixed`/`Cached` or
  # `always`/`cached`/`never` here) -- `-O verify-required` and touch are both plain
  # on/off, so `lib.types.bool` is the honest type rather than inventing an enum with no
  # real intermediate values.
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
