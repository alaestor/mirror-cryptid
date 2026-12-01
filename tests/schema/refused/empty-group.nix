let
  base = import ../valid/skeleton.nix;
in
base
// {
  groups.empty = {
    members = [ ];
    output = "empty.asc";
    class = "public";
  };
}
