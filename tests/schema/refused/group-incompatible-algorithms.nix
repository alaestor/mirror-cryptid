# The live break-glass bug: a post-quantum key paired with a conventional one, encrypted
# to together, decryptable by neither side alone.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials = {
    "alice/laptop" = {
      type = "pgp";
      purpose = "encryption";
      exposure = "offline";
      algorithm = "ed25519";
      rotationCadence = "1y";
    };
    "alice/laptop-bg" = {
      type = "pgp";
      purpose = "encryption";
      exposure = "offline";
      algorithm = "mlkem768-x25519";
      rotationCadence = "1y";
    };
  };
  groups.recipients = {
    members = [
      "alice/laptop"
      "alice/laptop-bg"
    ];
    output = "recipients.asc";
    class = "public";
    policy.mutually-encryptable = true;
  };
}
