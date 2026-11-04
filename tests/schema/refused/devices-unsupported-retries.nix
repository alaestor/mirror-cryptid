{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.token.provision.openpgp = {
    retries.user = 5;
    pins.user.prompt = true;
    pins.admin.prompt = true;
  };
}
