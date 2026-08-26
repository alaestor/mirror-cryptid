# age is encryption-only, mechanically (no signing or authentication mode): its plugin
# declares `purposes = [ "encryption" ]`, so any other purpose is refused at evaluation
# the same way `unsupported-purpose.nix` demonstrates for the synthetic test plugin.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/laptop-age" = {
    type = "age";
    purpose = "signing";
    exposure = "offline";
    rotationCadence = "1y";
    config.algorithm = "x25519";
  };
}
