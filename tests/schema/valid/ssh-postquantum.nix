# File-backed post-quantum hybrid SSH credentials (`mldsa44-ed25519`), for both
# authentication and signing, plus a `grant-usable` group mixing PQ and classic
# keys. Hardware landings remain scoped to token-supported algorithms.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials = {
    "alice/pq-auth" = {
      type = "ssh";
      purpose = "authentication";
      policy.maxExposure = "offline";
      policy.rotationCadence = "1y";
      config.algorithm = "mldsa44-ed25519";
    };
    "alice/pq-sign" = {
      type = "ssh";
      purpose = "signing";
      policy.maxExposure = "offline";
      policy.rotationCadence = "1y";
      config.algorithm = "mldsa44-ed25519";
    };
    "alice/classic-auth" = {
      type = "ssh";
      purpose = "authentication";
      policy.maxExposure = "offline";
      policy.rotationCadence = "1y";
      config.algorithm = "ed25519";
    };
  };
  groups.ssh-grants = {
    members = [
      "alice/pq-auth.public"
      "alice/classic-auth.public"
    ];
    output = "authorized_keys";
    class = "public";
    recipe = "grant-usable";
  };
}
