# The same live break-glass bug `group-incompatible-algorithms.nix` demonstrates for
# `pgp`, exercised through age's own `schema` module: a post-quantum recipient paired with
# a conventional one in a `mutually-encryptable` group. Unlike pgp's equality, which only
# approximates compatibility, age's rule is exact label-set agreement with no partial
# overlap -- the same eval-time check happens to model it exactly.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials = {
    "alice/laptop-age" = {
      type = "age";
      purpose = "encryption";
      policy.maxExposure = "offline";
      policy.rotationCadence = "1y";
      config.algorithm = "x25519";
    };
    "alice/laptop-age-pq" = {
      type = "age";
      purpose = "encryption";
      policy.maxExposure = "offline";
      policy.rotationCadence = "1y";
      config.algorithm = "mlkem768x25519";
    };
  };
  groups.recipients = {
    members = [
      "alice/laptop-age.public"
      "alice/laptop-age-pq.public"
    ];
    output = "recipients.txt";
    class = "public";
    recipe = "mutually-encryptable";
  };
}
