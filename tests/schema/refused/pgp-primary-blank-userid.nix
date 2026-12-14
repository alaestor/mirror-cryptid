let
  base = import ../valid/skeleton.nix;
in
base
// {
  credentials = base.credentials // {
    "alice/primary" = base.credentials."alice/primary" // {
      config = base.credentials."alice/primary".config // {
        userids = [ "   " ];
      };
    };
  };
}
