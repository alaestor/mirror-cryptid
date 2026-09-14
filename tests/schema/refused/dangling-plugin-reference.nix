# A plugin's `references` resolve against the same `declared` predicate
# `outputs.inputs` uses. Nothing is conjured into existence here either.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "linking";
    purpose = "signing";
    policy.maxExposure = "offline";
    policy.rotationCadence = "13mo";
    config.next = "alice/secondary";
  };
}
