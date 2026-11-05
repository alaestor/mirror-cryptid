{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.token.provision.openpgp = {
    retries = {
      user = 100;
      reset = 10;
      admin = 10;
    };
    pins.user.prompt = true;
    pins.admin.prompt = true;
  };
}
