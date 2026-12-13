# `landing.config.type` is constrained to `age-plugin-yubikey`'s enum (`tag` | `tagpq`).
let
  base = import ../valid/landing-age.nix;
in
base
// {
  landings."alice/card-encrypt"."yubikey-primary" =
    base.landings."alice/card-encrypt"."yubikey-primary"
    // {
      config = base.landings."alice/card-encrypt"."yubikey-primary".config // {
        type = "legacy";
      };
    };
}
