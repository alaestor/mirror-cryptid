{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.token = {
    serial = "12345678";
    provision.openpgp.pins.admni.prompt = true;
  };
}
