let
  base = import ../valid/credential-artifact-reference-chain.nix;
in
base
// {
  credentials = base.credentials // {
    "alice/one" = base.credentials."alice/one" // {
      config.next = "loop";
    };
  };
  groups.loop = {
    members = [ "alice/one.public" ];
    output = "loop.pub";
    class = "public";
  };
}
