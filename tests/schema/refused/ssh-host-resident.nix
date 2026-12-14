{
  schemaVersion = 1;
  vault.provider = "age-tarball";
  identities.alice = { };
  credentials."alice/host-ssh" = {
    type = "ssh";
    purpose = "authentication";
    policy = {
      maxExposure = "host-resident";
      rotationCadence = "1y";
    };
    config.algorithm = "ed25519";
  };
}
