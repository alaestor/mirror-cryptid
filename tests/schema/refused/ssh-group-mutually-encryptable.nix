# `mutually-encryptable` asked of a credential type with no encryption mode. An
# `authorized_keys` file grants each member access on its own and no operation involves two
# of them at once, so this is not the ssh plugin's own written refusal (ADR-0048 retired
# that) -- `mutually-encryptable` is simply not on ssh's published menu, so naming it here
# is refused the same generic way any unpublished recipe name would be
# (tests/schema/refused/group-unpublished-recipe.nix). What ssh publishes instead is
# `grant-usable`, for the property it actually can answer for: every grant in the file is
# one its member can use.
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
    recipe = "mutually-encryptable";
  };
}
