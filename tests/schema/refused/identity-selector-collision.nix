let
  base = import ../valid/full.nix;
in
base
// {
  identities = base.identities // {
    signers.meta.description = "A shadowed group.";
  };
}
