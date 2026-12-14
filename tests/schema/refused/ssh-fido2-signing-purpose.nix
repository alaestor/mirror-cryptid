let
  base = import ../valid/landing-ssh.nix;
in
base
// {
  credentials = base.credentials // {
    "alice/card-login" = base.credentials."alice/card-login" // {
      purpose = "signing";
    };
  };
}
