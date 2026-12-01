let
  base = import ../valid/pgp-on-card-keyset.nix;
  child = base.credentials."alice/card-encrypt";
in
base
// {
  credentials = base.credentials // {
    "alice/other-primary" = base.credentials."alice/primary";
    "alice/card-encrypt" = child // {
      config = child.config // {
        certifiedBy = "alice/other-primary.private";
      };
    };
  };
}
