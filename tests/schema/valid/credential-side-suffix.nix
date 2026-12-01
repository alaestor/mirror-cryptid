let
  base = import ./skeleton.nix;
  primary = builtins.head (builtins.attrValues base.credentials);
in
base
// {
  credentials."alice/primary.public" = primary;
  outputs.revocation = {
    mechanism = "pgp-revoke";
    config.material = "alice/primary.public.private";
    class = "public";
  };
}
