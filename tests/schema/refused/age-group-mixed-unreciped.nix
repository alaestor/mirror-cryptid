{
  schemaVersion = 1;
  vault.provider = "age-tarball";
  identities.alice = { };
  credentials."alice/classic" = {
    type = "age";
    purpose = "encryption";
    policy = {
      maxExposure = "offline";
      rotationCadence = "1y";
    };
    config.algorithm = "x25519";
  };
  credentials."alice/pq" = {
    type = "age";
    purpose = "encryption";
    policy = {
      maxExposure = "offline";
      rotationCadence = "1y";
    };
    config.algorithm = "mlkem768x25519";
  };
  groups.mixed = {
    class = "public";
    output = "recipients.txt";
    members = [
      { name = "alice/classic.public"; }
      { name = "alice/pq.public"; }
    ];
  };
}
