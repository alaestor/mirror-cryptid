let
  base = import ../valid/full.nix;
  signer = base.credentials."alice/card-sign";
in
base
// {
  credentials = base.credentials // {
    "alice/card-sign" = signer // {
      config = signer.config // {
        certifiedBy = "alice/laptop-age.private";
      };
    };
  };
}
