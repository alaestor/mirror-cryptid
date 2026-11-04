let
  base = import ../valid/full.nix;
in
base
// {
  groups = base.groups // {
    signers = base.groups.signers // {
      output = "/tmp/escaped";
    };
  };
}
