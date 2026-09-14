# A recipe no plugin publishes is unrepresentable rather than checked -- the
# same argument the `type` enum's own closed vocabulary makes, one level down. `age` publishes
# `mutually-encryptable`; it publishes nothing named `signed-by-committee`.
{
  schemaVersion = 1;
  vault.provider = "age-tarball";
  credentials = {
    "alice/laptop-age" = {
      type = "age";
      purpose = "encryption";
      policy.maxExposure = "offline";
      policy.rotationCadence = "1y";
      config.algorithm = "x25519";
    };
    "alice/desktop-age" = {
      type = "age";
      purpose = "encryption";
      policy.maxExposure = "offline";
      policy.rotationCadence = "1y";
      config.algorithm = "x25519";
    };
  };
  groups.recipients = {
    members = [
      "alice/laptop-age.public"
      "alice/desktop-age.public"
    ];
    output = "recipients.txt";
    class = "public";
    recipe = "signed-by-committee";
  };
}
