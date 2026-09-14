# Sealing to a recipient set with no member the operator can open would seal a
# key nobody can decrypt and leave `proof` with nothing to run. Refused at evaluation, not
# discovered at `apply` -- `builder-key`, the lone member of `recipients`, is itself
# `host-resident`, so no one holds its private half.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "age";
    purpose = "encryption";
    policy.maxExposure = "offline";
    policy.rotationCadence = "1y";
    config.algorithm = "x25519";
  };
  credentials."builder-key" = {
    type = "age";
    purpose = "encryption";
    policy.maxExposure = "host-resident";
    host = "builder";
    policy.rotationCadence = "1y";
    config.algorithm = "x25519";
  };
  groups."host-only" = {
    members = [ "builder-key.public" ];
    output = "recipients.txt";
    class = "public";
    recipe = "mutually-encryptable";
  };
  outputs."sealed" = {
    mechanism = "age-encrypt";
    config = {
      material = "alice/primary";
      recipients = "host-only";
    };
    class = "secret";
  };
}
