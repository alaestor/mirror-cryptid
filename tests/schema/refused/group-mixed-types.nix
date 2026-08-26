# One materialization lives in one plugin's box, so it cannot merge two plugins.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials = {
    "alice/primary" = {
      type = "pgp";
      purpose = "certification";
      exposure = "offline";
      rotationCadence = "13mo";
      config.algorithm = "ed25519";
    };
    "ci/token" = {
      type = "signing-only";
      purpose = "signing";
      exposure = "offline";
      rotationCadence = "1y";
      config.algorithm = "test";
    };
  };
  groups.signers = {
    members = [
      "alice/primary"
      "ci/token"
    ];
    output = "signers.asc";
    class = "public";
  };
}
