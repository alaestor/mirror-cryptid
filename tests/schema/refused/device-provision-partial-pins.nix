# Partial `provision.<applet>.pins` without `retries` would leave factory-default roles on hardware.
{
  schemaVersion = 1;
  vault.provider = "age-tarball";
  devices.yubikey-primary = {
    serial = "12345678";
    provision.piv.pins.pin.prompt = true;
  };
}
