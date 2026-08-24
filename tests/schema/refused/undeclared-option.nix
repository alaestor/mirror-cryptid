# The module system rejects what it does not declare, so the parked `extension.<name>`
# escape hatch is actively refused rather than merely unbuilt.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    exposure = "offline";
    algorithm = "ed25519";
    rotationCadence = "extend/13mo";
    extension.audit-tag = "quarterly";
  };
}
