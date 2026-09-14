# One materialization lives in one plugin's box, so it cannot merge two plugins.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials = {
    "alice/primary" = {
      type = "pgp";
      purpose = "certification";
      policy.maxExposure = "offline";
      policy.rotationCadence = "13mo";
      config.algorithm = "ed25519";
    };
    "ci/token" = {
      type = "signing-only";
      purpose = "signing";
      policy.maxExposure = "offline";
      policy.rotationCadence = "1y";
      config.algorithm = "test";
    };
  };
  groups.signers = {
    members = [
      "alice/primary.public"
      "ci/token.public"
    ];
    output = "signers.asc";
    class = "public";
  };
}
