let
  base = import ../valid/devices-provisioned.nix;
in
base // { devices.token.provision.openpgp.pins.user.command = [ "" ]; }
