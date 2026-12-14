let
  original = import ../valid/landing-ssh.nix;
in
original // { devices.yubikey-primary.serial = null; }
