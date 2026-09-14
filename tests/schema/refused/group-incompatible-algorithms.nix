# The live break-glass bug: a post-quantum key paired with a conventional one, encrypted
# to together, decryptable by neither side alone.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials = {
    "alice/laptop" = {
      type = "pgp";
      purpose = "encryption";
      policy.maxExposure = "offline";
      policy.rotationCadence = "1y";
      config.algorithm = "ed25519";
    };
    "alice/laptop-bg" = {
      type = "pgp";
      purpose = "encryption";
      policy.maxExposure = "offline";
      policy.rotationCadence = "1y";
      config.algorithm = "mlkem768-x25519";
    };
  };
  groups.recipients = {
    members = [
      "alice/laptop.public"
      "alice/laptop-bg.public"
    ];
    output = "recipients.asc";
    class = "public";
    recipe = "mutually-encryptable";
  };
}
