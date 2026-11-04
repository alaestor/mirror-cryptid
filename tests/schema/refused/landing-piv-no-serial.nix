let
  base = import ../valid/landing-ssh-piv.nix;
in
base // { devices.token.serial = null; }
