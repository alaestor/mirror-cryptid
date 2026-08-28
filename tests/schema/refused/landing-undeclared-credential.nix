# A landing's credential key resolves to a declared credential or it is a typo
# (ADR-0064).
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
  landings."alice/card-sign"."yubikey-primary" = {
    recipe = "generate-on-card";
  };
}
