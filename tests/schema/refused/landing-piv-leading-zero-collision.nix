let
  base = import ./landing-piv-cross-plugin-collision.nix;
in
base
// {
  devices = base.devices // {
    alias = {
      serial = "0${base.devices.token.serial}";
    };
  };
  landings = base.landings // {
    "alice/age".alias = base.landings."alice/age".token;
  };
}
