{
  schemaVersion = 1;
  vault.provider = "age-tarball";
  credentials.same = {
    type = "age";
    purpose = "encryption";
    policy.maxExposure = "offline";
    policy.rotationCadence = "never";
    config.algorithm = "x25519";
  };
  groups.same = {
    class = "public";
    members = [ { name = "same.public"; } ];
    output = "recipients.txt";
  };
}
