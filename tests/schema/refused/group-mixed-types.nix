# One materialization lives in one plugin's box, so it cannot merge two plugins.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials = {
    "alice/primary" = {
      type = "pgp";
      purpose = "certification";
      exposure = "offline";
      algorithm = "ed25519";
      rotationCadence = "extend/13mo";
    };
    "ci/token" = {
      type = "signing-only";
      purpose = "signing";
      exposure = "offline";
      algorithm = "test";
      rotationCadence = "1y";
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
