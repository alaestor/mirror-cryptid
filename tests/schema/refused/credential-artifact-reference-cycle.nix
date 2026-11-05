# A plugin reference folds into the same dependency graph an output's
# `inputs` does, so a cycle through credentials is refused exactly like one through
# outputs -- credentials just didn't have edges to cycle through before this mechanism.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials = {
    "alice/one" = {
      type = "linking";
      purpose = "signing";
      policy.maxExposure = "offline";
      policy.rotationCadence = "13mo";
      config.next = "alice/two.private";
    };
    "alice/two" = {
      type = "linking";
      purpose = "signing";
      policy.maxExposure = "offline";
      policy.rotationCadence = "13mo";
      config.next = "alice/one.public";
    };
  };
}
