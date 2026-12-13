let
  base = import ../valid/landing-ssh-piv.nix;
  cred = base.credentials."alice/piv-sign";
in
base
// {
  credentials = base.credentials // {
    "alice/piv-sign" = cred // {
      config = cred.config // {
        algorithm = "ed25519";
      };
    };
  };
}
