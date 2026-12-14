let
  base = import ../valid/landing-ssh-piv.nix;
in
base
// {
  credentials = base.credentials // {
    "alice/piv-sign" = base.credentials."alice/piv-sign" // {
      purpose = "authentication";
    };
  };
}
