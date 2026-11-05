{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.token.provision.piv = {
    retries = {
      pin = 10;
      puk = 10;
    };
    pins.pin.prompt = true;
  };
}
