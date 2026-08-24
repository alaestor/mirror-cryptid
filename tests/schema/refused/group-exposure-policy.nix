# `max-exposure = hardware` rejects a host-resident member.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
  credentials = {
    "alice/card-sign" = {
      type = "pgp";
      purpose = "signing";
      exposure = "hardware";
      device = "yubikey-primary";
      algorithm = "ed25519";
      rotationCadence = "13mo";
    };
    "builder/sign" = {
      type = "pgp";
      purpose = "signing";
      exposure = "host-resident";
      host = "builder";
      algorithm = "ed25519";
      rotationCadence = "3mo";
    };
  };
  groups.signers = {
    members = [
      "alice/card-sign"
      "builder/sign"
    ];
    output = "signers.asc";
    class = "public";
    policy.max-exposure = "hardware";
  };
}
