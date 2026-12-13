let
  base = import ../valid/landing-ssh.nix;
  cred = base.credentials."alice/card-login";
in
base
// {
  credentials = base.credentials // {
    "alice/card-login" = cred // {
      config = cred.config // {
        algorithm = "mldsa44-ed25519";
      };
    };
  };
}
