let
  base = import ../valid/landing-ssh-piv.nix;
in
base
// {
  devices = base.devices // {
    alias = base.devices.token;
  };
  landings."alice/piv-sign" = base.landings."alice/piv-sign" // {
    alias = base.landings."alice/piv-sign".token;
  };
}
