# The v0.1.0 acceptance target: the operator's real protocol, written in the schema's own
# language, before the schema can express all of it.
#
# This fixture is deliberately NOT under `valid/` or `refused/` -- `tests/schema/default.nix`
# scans only those two, so nothing here gates a check today. It is a milestone, not a test:
# every way it fails to evaluate is a named gap in v0.1.0's expressiveness, and the release
# is done when this file moves to `valid/` unchanged and the corpus accepts it. See
# `plan/README.md`'s v0.1.0 milestone.
#
# Known gaps, as of writing -- each one is a task on that milestone:
#   * `settings.diagnostics.<name>` does not exist (ADR-0073).
#   * `pgp` refuses any credential that is not an `offline` certification primary, so every
#     subkey below is refused by `plugin_pgp/scope.py` rather than by the schema (ADR-0070).
#   * `outputs` are declared but not dispatchable, and no `rekey` mechanism exists yet
#     (ADR-0071).
{
  schemaVersion = 1;

  vault.provider = "luks";

  settings = {
    warnings-as-errors = false;
    diagnostics = {
      # A hardware credential whose only copy is on one token (ADR-0070). Deliberately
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
        command = [
          "diceware"
          "-n"
          "5"
        ];
      };
      pins.management-key = {
        command = [
          "diceware"
          "-n"
          "5"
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
      exposure = "offline";
      rotationCadence = "never";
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
      exposure = "hardware";
      rotationCadence = "13mo";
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
      exposure = "hardware";
      rotationCadence = "13mo";
      config = {
        algorithm = "cv25519";
        expiry = "13mo";
        certifiedBy = "alice/primary";
      };
    };

    # A further signing subkey that lives on a host, delivered age-encrypted (see `outputs`).
    "alice/builder-sign" = {
      type = "pgp";
      identity = "alice";
      purpose = "signing";
      exposure = "host-resident";
      host = "builder";
      rotationCadence = "3mo";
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
      exposure = "hardware";
      rotationCadence = "1y";
      meta.recovery = "alice/laptop-age-bg";
      config.algorithm = "x25519";
    };

    "alice/laptop-age-bg" = {
      type = "age";
      identity = "alice";
      purpose = "encryption";
      exposure = "offline";
      rotationCadence = "1y";
      meta.description = "Offline recovery pair for alice/laptop-age.";
      config.algorithm = "x25519";
    };

    # Two ssh keys: one resident on the token, one offline recovery.
    "alice/card-login" = {
      type = "ssh";
      identity = "alice";
      purpose = "authentication";
      exposure = "hardware";
      rotationCadence = "13mo";
      meta.recovery = "alice/card-login-bg";
      config.algorithm = "ed25519";
    };

    "alice/card-login-bg" = {
      type = "ssh";
      identity = "alice";
      purpose = "authentication";
      exposure = "offline";
      rotationCadence = "13mo";
      meta.description = "Offline recovery pair for alice/card-login.";
      config.algorithm = "ed25519";
    };
  };

  landings = {
    # `generate-on-card` is refused here (ADR-0075): a resident signing subkey needs an
    # embedded backsig only the subkey's own secret can author, and `sq` cannot make that
    # true for material an offline `alice/primary` never shared a place with. `copy-to-card`
    # mints the subkey in the vault under the offline primary -- where both secrets really
    # are co-resident for the moment binding is possible -- then stages a copy onto the
    # token; the vault keeps its own copy rather than ever destroying it (ADR-0065), so this
    # is strictly more recoverable than `generate-on-card` was, at the cost of the subkey's
    # secret existing somewhere besides the token.
    "alice/card-sign"."yubikey-primary" = {
      recipe = "copy-to-card";
      config.touchPolicy = "Cached";
    };
    "alice/card-encrypt"."yubikey-primary" = {
      recipe = "generate-on-card";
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
    # ADR-0071: the host subkey, re-encrypted for delivery to the builder. The one step that
    # moves private material out of the vault, and therefore one cryptid plans and proves.
    "builder-sign-for-builder" = {
      # `mechanism` name and `class` are both placeholders -- see
      # plan/12-host-material-rekeying's two open questions (the name collides with the
      # vault's own `rekey` verb, and an encrypted-at-rest blob's class is undecided).
      mechanism = "rekey";
      inputs = [
        "alice/builder-sign"
        "may-decrypt-my-files"
      ];
      class = "secret";
    };
  };
}
