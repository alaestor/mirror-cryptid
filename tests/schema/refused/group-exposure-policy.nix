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
      rotationCadence = "13mo";
      config.algorithm = "ed25519";
    };
    "builder/sign" = {
      type = "pgp";
      purpose = "signing";
      exposure = "host-resident";
      host = "builder";
      rotationCadence = "3mo";
      config.algorithm = "ed25519";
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
