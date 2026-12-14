let
  base = import ../valid/landing-age.nix;
in
base
// {
  credentials = base.credentials // {
    "alice/card-encrypt" = base.credentials."alice/card-encrypt" // {
      config.algorithm = "mlkem768x25519";
    };
  };
}
