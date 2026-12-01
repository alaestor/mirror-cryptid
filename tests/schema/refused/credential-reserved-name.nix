let
  base = import ../valid/skeleton.nix;
in
base
// {
  credentials."alice/current/primary" = builtins.head (builtins.attrValues base.credentials);
}
