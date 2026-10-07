{
  schemaVersion = 1;
  vault.provider = "luks";

  credentials."alice/key" = {
    type = "age";
    purpose = "encryption";
    policy.maxExposure = "offline";
    policy.rotationCadence = "1y";
    config.algorithm = "x25519";
  };

  groups.recipients = {
    members = [ "alice/key.private" ];
    output = "recipients.txt";
    class = "public";
  };
}
