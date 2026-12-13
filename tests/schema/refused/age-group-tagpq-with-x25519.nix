# A post-quantum `tagpq` hardware landing paired with a classic `x25519` software key
# cannot share a `mutually-encryptable` group.
let
  base = import ../valid/landing-age-tagpq.nix;
in
base
// {
  credentials = base.credentials // {
    "alice/card-encrypt-pq-bg" = base.credentials."alice/card-encrypt-pq-bg" // {
      config.algorithm = "x25519";
    };
  };
}
