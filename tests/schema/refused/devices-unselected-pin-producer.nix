# A PIN with no producer selected -- neither `prompt` nor `command` -- has no default
# spelling.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.provision.openpgp = {
    pins.user = { };
  };
}
