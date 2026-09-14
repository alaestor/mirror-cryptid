# `max-exposure = hardware` rejects a host-resident member.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
  credentials = {
    "alice/card-sign" = {
      type = "pgp";
      purpose = "signing";
      policy.maxExposure = "hardware";
      policy.rotationCadence = "13mo";
      config.algorithm = "ed25519";
    };
    "builder/sign" = {
      type = "pgp";
      purpose = "signing";
      policy.maxExposure = "host-resident";
      host = "builder";
      policy.rotationCadence = "3mo";
      config.algorithm = "ed25519";
    };
  };
  groups.signers = {
    members = [
      "alice/card-sign.public"
      "builder/sign.public"
    ];
    output = "signers.asc";
    class = "public";
    policy.max-exposure = "hardware";
  };
}
