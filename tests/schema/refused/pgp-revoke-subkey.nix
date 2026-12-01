let
  base = import ../valid/full.nix;
in
base
// {
  outputs = base.outputs // {
    revoked-primary = base.outputs.revoked-primary // {
      config.material = "alice/card-sign.private";
    };
  };
}
