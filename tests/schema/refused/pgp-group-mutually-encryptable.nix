# A certify-only primary cannot establish the advertised encryption property.
{
  schemaVersion = 1;
  vault.provider = "age-tarball";
  credentials.primary = {
    type = "pgp";
    purpose = "certification";
    policy.maxExposure = "offline";
    policy.rotationCadence = "1y";
    config.userids = [ "Test <test@example.invalid>" ];
  };
  groups.recipients = {
    members = [ "primary.public" ];
    output = "recipients.pgp";
    recipe = "mutually-encryptable";
  };
}
