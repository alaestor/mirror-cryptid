# A classic `tag` hardware landing paired with a post-quantum `mlkem768x25519` software
# key cannot share a `mutually-encryptable` group.
let
  base = import ../valid/landing-age-tagpq.nix;
in
base
// {
  landings."alice/card-encrypt-pq"."yubikey-primary" =
    base.landings."alice/card-encrypt-pq"."yubikey-primary"
    // {
      config = base.landings."alice/card-encrypt-pq"."yubikey-primary".config // {
        type = "tag";
      };
    };
}
