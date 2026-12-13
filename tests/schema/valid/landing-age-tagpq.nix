# A post-quantum (`tagpq`) PIV age landing paired with an `mlkem768x25519` software
# break-glass key in a `mutually-encryptable` group. Applicable against the hardware
# double, proving end-to-end C2SP piv-data sealing, RFC 9925 unsigned certificate
# discovery, and shared PQ ciphertext decryption across hardware and software recipients.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary = {
    serial = "0012345678";
    provision.piv = {
      pins.pin = {
        prompt = true;
      };
      pins.puk = {
        command = [
          "shuf"
          "-i"
          "10000000-99999999"
          "-n"
          "1"
        ];
      };
      pins.management-key = {
        command = [
          "openssl"
          "rand"
          "-hex"
          "24"
        ];
      };
    };
    meta.description = "Daily-driver token with PQ age landing.";
  };
  credentials."alice/card-encrypt-pq" = {
    type = "age";
    purpose = "encryption";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "13mo";
    meta.recovery = "alice/card-encrypt-pq-bg";
    config.algorithm = "mlkem768x25519";
  };
  credentials."alice/card-encrypt-pq-bg" = {
    type = "age";
    purpose = "encryption";
    policy.maxExposure = "offline";
    policy.rotationCadence = "13mo";
    config.algorithm = "mlkem768x25519";
  };
  landings."alice/card-encrypt-pq"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.type = "tagpq";
    config.slot = "82";
    config.pinPolicy = "always";
    config.touchPolicy = "always";
  };
  groups.pq-recipients = {
    members = [
      "alice/card-encrypt-pq.public"
      "alice/card-encrypt-pq-bg.public"
    ];
    output = "recipients-pq.txt";
    class = "public";
    recipe = "mutually-encryptable";
    policy.max-exposure = "hardware";
  };
}
