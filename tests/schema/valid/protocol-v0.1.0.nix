# The operator's real protocol, written in the schema's own language: an eternal offline
# PGP certification primary; resident sign and encrypt subkeys with expiry, landed on the
# token; a further signing subkey sealed under age encryption for hand-off to a host; two age keys
# and two ssh keys, each resident plus offline recovery; and the tested `recipients.txt`
# and `authorized_keys` those pairs materialize into.
{
  schemaVersion = 1;

  vault.provider = "luks";

  settings = {
    warnings-as-errors = false;
    diagnostics = {
      # A hardware credential whose only copy is on one token. Deliberately
      # `warn` and not `error`: the offline primary below is this protocol's answer to it.
      sole-certifier = "warn";
      rotation-overdue = "warn";
    };
  };

  identities.alice.meta.description = "Personal identity.";

  devices.yubikey-primary = {
    meta.description = "Daily-driver token.";
    serial = "12345678";
    provision.openpgp = {
      retries = {
        user = 5;
        admin = 3;
        reset = 3;
      };
      pins.user = {
        prompt = true;
      };
      pins.admin = {
        command = [
          "diceware"
          "-n"
          "5"
        ];
      };
    };
    provision.piv = {
      pins.pin = {
        prompt = true;
      };
      pins.puk = {
        # Exactly 8 digits (`PIN_CONSTRAINTS`, plugin_yubikey/constants.py) -- a
        # passphrase-word producer like `pins.admin`'s `diceware` cannot satisfy that
        # shape, so this one is a `shuf`-picked 8-digit integer instead (the `-i` range's
        # own low bound keeps every draw exactly 8 digits, never fewer with a dropped
        # leading zero).
        command = [
          "shuf"
          "-i"
          "10000000-99999999"
          "-n"
          "1"
        ];
      };
      pins.management-key = {
        # 24 bytes, hex-encoded (`PIN_CONSTRAINTS`, plugin_yubikey/constants.py) -- a
        # passphrase-word producer like `pins.admin`'s `diceware` cannot satisfy that
        # shape, so this one is `openssl rand -hex 24` instead.
        command = [
          "openssl"
          "rand"
          "-hex"
          "24"
        ];
      };
    };
  };

  credentials = {
    # Eternal offline primary: it certifies, it never expires, and it never leaves the vault.
    "alice/primary" = {
      type = "pgp";
      identity = "alice";
      purpose = "certification";
      policy.maxExposure = "offline";
      policy.rotationCadence = "never";
      meta.description = "Eternal offline certification primary.";
      config = {
        algorithm = "ed25519";
        userids = [ "Alice Adams <alice@example.org>" ];
        expiry = "never";
      };
    };

    # Resident subkeys with expiry, landed on the token below.
    "alice/card-sign" = {
      type = "pgp";
      identity = "alice";
      purpose = "signing";
      # Vault-resident until copy-to-card lands it (plugin_pgp.landing's own
      # check_landing_scope contract: copy-to-card stages a vault-resident secret
      # onto the card, so its credential must be "offline", not "hardware").
      policy.maxExposure = "offline";
      policy.rotationCadence = "13mo";
      config = {
        algorithm = "ed25519";
        expiry = "13mo";
        certifiedBy = "alice/primary";
      };
    };

    "alice/card-encrypt" = {
      type = "pgp";
      identity = "alice";
      purpose = "encryption";
      # Vault-resident until copy-to-card lands it -- same contract as
      # alice/card-sign above.
      policy.maxExposure = "offline";
      policy.rotationCadence = "13mo";
      config = {
        algorithm = "ed25519";
        expiry = "13mo";
        certifiedBy = "alice/primary";
      };
    };

    # A further signing subkey that lives on a host, delivered age-encrypted (see `outputs`).
    "alice/builder-sign" = {
      type = "pgp";
      identity = "alice";
      purpose = "signing";
      policy.maxExposure = "host-resident";
      host = "builder";
      policy.rotationCadence = "3mo";
      config = {
        algorithm = "ed25519";
        expiry = "3mo";
        certifiedBy = "alice/primary";
      };
    };

    # Two age keys: one resident, one offline recovery.
    "alice/laptop-age" = {
      type = "age";
      identity = "alice";
      purpose = "encryption";
      policy.maxExposure = "hardware";
      policy.rotationCadence = "1y";
      meta.recovery = "alice/laptop-age-bg";
      config.algorithm = "x25519";
    };

    "alice/laptop-age-bg" = {
      type = "age";
      identity = "alice";
      purpose = "encryption";
      policy.maxExposure = "offline";
      policy.rotationCadence = "1y";
      meta.description = "Offline recovery pair for alice/laptop-age.";
      config.algorithm = "x25519";
    };

    # Two ssh keys: one resident on the token, one offline recovery.
    "alice/card-login" = {
      type = "ssh";
      identity = "alice";
      purpose = "authentication";
      policy.maxExposure = "hardware";
      policy.rotationCadence = "13mo";
      meta.recovery = "alice/card-login-bg";
      config.algorithm = "ed25519";
    };

    "alice/card-login-bg" = {
      type = "ssh";
      identity = "alice";
      purpose = "authentication";
      policy.maxExposure = "offline";
      policy.rotationCadence = "13mo";
      meta.description = "Offline recovery pair for alice/card-login.";
      config.algorithm = "ed25519";
    };
  };

  landings = {
    # `generate-on-card` is refused here: a resident signing subkey needs an
    # embedded backsig only the subkey's own secret can author, and `sq` cannot make that
    # true for material an offline `alice/primary` never shared a place with. `copy-to-card`
    # mints the subkey in the vault under the offline primary -- where both secrets really
    # are co-resident for the moment binding is possible -- then stages a copy onto the
    # token; the vault keeps its own copy rather than ever destroying it, so this
    # is strictly more recoverable than `generate-on-card` was, at the cost of the subkey's
    # secret existing somewhere besides the token.
    "alice/card-sign"."yubikey-primary" = {
      recipe = "copy-to-card";
      config.touchPolicy = "Cached";
    };
    # `generate-on-card` only ever mints jointly with its `certifiedBy` primary's own
    # landing: `plugin_pgp.landing` requires co-residency. `alice/primary` is `offline`
    # and declares no landing of its own, so nothing ever
    # lands the SIG slot that a joint generate needs. `copy-to-card` has no such
    # dependency (it stages the vault-resident subkey the offline primary already
    # certified), the same reasoning `alice/card-sign` above already follows.
    "alice/card-encrypt"."yubikey-primary" = {
      recipe = "copy-to-card";
      config.touchPolicy = "Cached";
    };
    "alice/laptop-age"."yubikey-primary" = {
      recipe = "generate-on-card";
      config = {
        slot = "82";
        pinPolicy = "once";
        touchPolicy = "always";
      };
    };
    "alice/card-login"."yubikey-primary" = {
      recipe = "generate-on-card";
      config = {
        discoverable = true;
        application = "ssh:alice";
        verifyRequired = false;
        touchRequired = true;
      };
    };
  };

  # The tested public files. Each group's proof is what makes "tested" mean something:
  # `mutually-encryptable` is age's, and the ssh group is materialized and round-tripped.
  groups = {
    "may-decrypt-my-files" = {
      members = [
        "alice/laptop-age"
        "alice/laptop-age-bg"
      ];
      output = "recipients.txt";
      class = "public";
      recipe = "mutually-encryptable";
      policy.max-exposure = "hardware";
    };

    "may-login-to-hosts" = {
      members = [
        "alice/card-login"
        "alice/card-login-bg"
      ];
      output = "authorized_keys";
      class = "public";
    };
  };

  outputs = {
    # The host subkey, age-encrypted so it can leave the vault at all. The one
    # step that moves private material out, and therefore one cryptid plans and proves.
    #
    # The deployment story this models, end to end:
    #
    #   1. cryptid mints `alice/builder-sign` offline, in the vault, certified by the
    #      primary and generation-numbered like any credential.
    #   2. This output seals it *to the operator's own admin keys* -- the
    #      `may-decrypt-my-files` recipients, alice's laptop age key plus its offline
    #      backup. Not to the builder: the builder's host key was minted by sshd, cryptid
    #      never saw it, and the schema has no way to name foreign material on purpose.
    #   3. The sealed blob is exported, and the operator drops it into their NixOS flake's
    #      agenix secrets.
    #   4. agenix's own `--rekey` re-encrypts it to the builder's host key and deploys it.
    #
    # So cryptid's job ends at "safe to hand to a deployment system", and agenix's begins
    # there. Sealing to yourself is the whole point, not a placeholder: every recipient is
    # one the operator can open, which is what makes this output's `proof` -- decrypt and
    # compare against the material it claims -- something cryptid can actually run.
    "builder-sign-sealed" = {
      mechanism = "age-encrypt";
      config = {
        material = "alice/builder-sign";
        recipients = "may-decrypt-my-files";
      };
      # Private key material, encrypted at rest. `secret` because a mechanism gives no
      # guarantee its product is public-safe, so the operator states the judgement rather
      # than inheriting it; leaving the vault is the export's business, not the class's.
      class = "secret";
    };
  };
}
