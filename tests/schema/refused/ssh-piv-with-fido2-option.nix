let
  base = import ../valid/landing-ssh-piv.nix;
  landing = base.landings."alice/piv-sign".token;
in
base
// {
  landings."alice/piv-sign".token = landing // {
    config = landing.config // {
      discoverable = true;
    };
  };
}
