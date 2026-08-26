# A plugin's `references` (ADR-0040) resolve against the same `declared` predicate
# `outputs.inputs` uses. Nothing is conjured into existence here either.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "linking";
    purpose = "signing";
    exposure = "offline";
    rotationCadence = "13mo";
    config.next = "alice/secondary";
  };
}
