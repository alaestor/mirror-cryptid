# Production-shaped post-quantum migration schema used by `checks.migration-simulated`
# and `checks.migration-vm`. Exercises imported eternal offline PGP primary + fresh
# copy-to-card subkeys, tagpq ML-KEM-768+X25519 PIV age landing + offline break-glass
# group, discoverable FIDO2 SSH login + fresh ML-DSA-44+Ed25519 break-glass group, and
# PIV slot 9c SSH signing CA with X.509 slot certificate.
{
  schemaVersion = 1;
  vault.provider = "luks";

  devices.yubikey-primary = {
    serial = "33205814";
    meta.description = "Simulated primary token for post-quantum migration rehearsal.";
    provision.openpgp = {
      retries = {
        user = 10;
        reset = 10;
        admin = 10;
      };
      pins.user.prompt = true;
      pins.admin.command = [
        "diceware"
        "-n"
        "5"
      ];
    };
    provision.piv = {
      retries = {
        pin = 10;
        puk = 10;
      };
      pins.pin.prompt = true;
      pins.puk.command = [
        "shuf"
        "-i"
        "10000000-99999999"
        "-n"
        "1"
      ];
      pins.management-key.command = [
        "openssl"
        "rand"
        "-hex"
        "24"
      ];
    };
  };

  credentials = {
    "Alaestor/pgp-primary" = {
      type = "pgp";
      purpose = "certification";
      policy.maxExposure = "offline";
      policy.rotationCadence = "5y";
      config = {
        algorithm = "ed25519";
        expiry = "never";
        userids = [ "Alaestor Weissman <Alaestor@0x04.cc>" ];
      };
    };

    "Alaestor/pgp-primary-sig" = {
      type = "pgp";
      purpose = "signing";
      policy.maxExposure = "hardware";
      policy.rotationCadence = "13mo";
      config = {
        algorithm = "ed25519";
        expiry = "13mo";
        certifiedBy = "Alaestor/pgp-primary.private";
      };
    };

    "Alaestor/pgp-primary-enc" = {
      type = "pgp";
      purpose = "encryption";
      policy.maxExposure = "hardware";
      policy.rotationCadence = "13mo";
      config = {
        algorithm = "ed25519";
        expiry = "13mo";
        certifiedBy = "Alaestor/pgp-primary.private";
      };
    };

    "Alaestor/age-resident" = {
      type = "age";
      purpose = "encryption";
      policy.maxExposure = "hardware";
      policy.rotationCadence = "13mo";
      meta.recovery = "Alaestor/age-resident-bg";
      config.algorithm = "mlkem768x25519";
    };

    "Alaestor/age-resident-bg" = {
      type = "age";
      purpose = "encryption";
      policy.maxExposure = "offline";
      policy.rotationCadence = "5y";
      config.algorithm = "mlkem768x25519";
    };

    "Alaestor/ssh-resident" = {
      type = "ssh";
      purpose = "authentication";
      policy.maxExposure = "hardware";
      policy.rotationCadence = "13mo";
      meta.recovery = "Alaestor/ssh-resident-bg";
      config.algorithm = "ed25519";
    };

    "Alaestor/ssh-resident-bg" = {
      type = "ssh";
      purpose = "authentication";
      policy.maxExposure = "offline";
      policy.rotationCadence = "5y";
      config.algorithm = "mldsa44-ed25519";
    };

    "Alaestor/ssh-agent-ca" = {
      type = "ssh";
      purpose = "signing";
      policy.maxExposure = "hardware";
      policy.rotationCadence = "13mo";
      config.algorithm = "ecdsa-p256";
    };
  };

  landings = {
    "Alaestor/pgp-primary-sig".yubikey-primary = {
      recipe = "copy-to-card";
      config.touchPolicy = "Cached";
    };
    "Alaestor/pgp-primary-enc".yubikey-primary = {
      recipe = "copy-to-card";
      config.touchPolicy = "Cached";
    };
    "Alaestor/age-resident".yubikey-primary = {
      recipe = "generate-on-card";
      config = {
        type = "tagpq";
        slot = "82";
        pinPolicy = "once";
        touchPolicy = "always";
      };
    };
    "Alaestor/ssh-resident".yubikey-primary = {
      recipe = "generate-on-card";
      config = {
        discoverable = true;
        application = "ssh:alaestor";
        verifyRequired = true;
        touchRequired = true;
      };
    };
    "Alaestor/ssh-agent-ca".yubikey-primary = {
      recipe = "copy-to-piv";
      config = {
        slot = "9c";
        pinPolicy = "once";
        touchPolicy = "always";
      };
    };
  };

  groups = {
    age-recipients = {
      members = [
        "Alaestor/age-resident.public"
        "Alaestor/age-resident-bg.public"
      ];
      output = "recipients-pq.txt";
      class = "public";
      recipe = "mutually-encryptable";
      policy.max-exposure = "hardware";
    };
    ssh-authorized-keys = {
      members = [
        "Alaestor/ssh-resident.public"
        "Alaestor/ssh-resident-bg.public"
      ];
      output = "authorized_keys";
      class = "public";
      recipe = "grant-usable";
    };
  };
}
