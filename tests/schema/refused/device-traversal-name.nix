let
  base = import ../valid/skeleton.nix;
in
base // { devices."../escape".serial = "12345678"; }
