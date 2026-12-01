let
  base = import ../valid/pgp-on-card-keyset.nix;
in
base
// {
  credentials = base.credentials // {
    "alice/other-decrypt" = base.credentials."alice/card-encrypt";
  };
  landings = base.landings // {
    "alice/other-decrypt" = base.landings."alice/card-encrypt";
  };
}
