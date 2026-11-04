{
  schemaVersion = 1;
  vault.provider = "luks";
  outputs.paper = {
    mechanism = "pgp-paperkey";
    class = "secret";
  };
}
