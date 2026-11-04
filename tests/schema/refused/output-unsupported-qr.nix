{
  schemaVersion = 1;
  vault.provider = "luks";
  outputs.qr = {
    mechanism = "qrencode";
    class = "secret";
  };
}
