let
  base = import ../valid/devices-provisioned.nix;
in
base // { devices."token/escaped" = base.devices.yubikey-primary; }
