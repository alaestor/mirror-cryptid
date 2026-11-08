let
  device = {
    serial = "12345678";
    provision.piv.pins = {
      pin.prompt = true;
      puk.prompt = true;
      management-key.prompt = true;
    };
  };
in
{
  schemaVersion = 1;
  vault.provider = "age-tarball";
  devices.first = device;
  devices.second = device;
}
