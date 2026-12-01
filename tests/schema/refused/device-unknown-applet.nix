let
  base = import ../valid/skeleton.nix;
in
base // { devices.token.provision."../escape".pins.user.prompt = true; }
