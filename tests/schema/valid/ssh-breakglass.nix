# A break-glass setup: a `hardware`
# ssh credential's `meta.recovery` names an ordinary `offline` ssh credential, the operator's
# way in when the token is gone. Nothing checks the name -- `dangling-meta-recovery.nix`
# already proves that generically -- so what this fixture proves instead is that ssh has no
# extra objection of its own: the resolvable pointer sits beside a real landing, and neither
# credential is coerced into a group, `mutually-encryptable` or otherwise (ssh does not
# publish that recipe at all -- tests/schema/refused/ssh-group-mutually-encryptable.nix).
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.serial = "12345678";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
  credentials."alice/card-login" = {
    type = "ssh";
    purpose = "authentication";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "13mo";
    meta.recovery = "alice/card-login-bg";
    config.algorithm = "ed25519";
  };
  credentials."alice/card-login-bg" = {
    type = "ssh";
    purpose = "authentication";
    policy.maxExposure = "offline";
    policy.rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
  landings."alice/card-login"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.discoverable = true;
    config.application = "ssh:alice";
    config.verifyRequired = false;
    config.touchRequired = true;
  };
}
