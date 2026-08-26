# `mutually-encryptable` asked of a credential type with no encryption mode. An
# `authorized_keys` file grants each member access on its own and no operation involves two
# of them at once, so the policy is not false here -- it is unanswerable, and the ssh
# plugin's own `schema` module refuses it rather than letting a schema claim a guarantee
# nothing checks.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials = {
    "alice/laptop-ssh" = {
      type = "ssh";
      purpose = "authentication";
      exposure = "offline";
      rotationCadence = "1y";
      config.algorithm = "ed25519";
    };
    "alice/desktop-ssh" = {
      type = "ssh";
      purpose = "authentication";
      exposure = "offline";
      rotationCadence = "1y";
      config.algorithm = "ed25519";
    };
  };
  groups.builders = {
    members = [
      "alice/laptop-ssh"
      "alice/desktop-ssh"
    ];
    output = "authorized_keys";
    class = "public";
    policy.mutually-encryptable = true;
  };
}
