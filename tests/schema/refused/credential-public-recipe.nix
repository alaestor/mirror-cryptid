let
  base = import ../valid/skeleton.nix;
  primary = builtins.head (builtins.attrValues base.credentials);
in
base
// {
  credentials.invalid = primary // {
    class = "public";
  };
}
