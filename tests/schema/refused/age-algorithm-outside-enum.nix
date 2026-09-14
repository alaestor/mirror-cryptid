# Unlike `pgp`'s free `algorithm` string, age's is a typed enum of the format's own values
# (schema.md's "Algorithm compatibility"): a value outside it is unrepresentable rather than
# checked at runtime.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/laptop-age" = {
    type = "age";
    purpose = "encryption";
    policy.maxExposure = "offline";
    policy.rotationCadence = "1y";
    config.algorithm = "brainpoolp512";
  };
}
