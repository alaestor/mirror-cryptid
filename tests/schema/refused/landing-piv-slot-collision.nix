let
  base = import ../valid/landing-ssh-piv.nix;
in
base
// {
  credentials = base.credentials // {
    "alice/other" = base.credentials."alice/piv-sign";
  };
  landings = base.landings // {
    "alice/other" = base.landings."alice/piv-sign";
  };
}
