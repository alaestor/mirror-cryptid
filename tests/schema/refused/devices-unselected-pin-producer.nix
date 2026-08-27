# A PIN with no producer selected -- neither `prompt` nor `command` -- has no default
# spelling (ADR-0059).
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.provision.openpgp = {
    touchPolicy = "cached";
    pins.user = { };
  };
}
