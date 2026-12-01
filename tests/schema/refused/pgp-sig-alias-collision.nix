let
  base = import ./pgp-sig-slot-collision.nix;
in
base
// {
  devices = base.devices // {
    alias.serial = "0${base.devices.yubikey-primary.serial}";
  };
  landings = base.landings // {
    "alice/card-sign".alias = base.landings."alice/card-sign".yubikey-primary;
  };
}
