let
  base = import ../valid/pgp-offline-subkey.nix;
in
base
// {
  credentials = base.credentials // {
    "alice/primary-encrypt" = base.credentials."alice/primary-encrypt" // {
      config = base.credentials."alice/primary-encrypt".config // {
        userids = [ "Subkey UID <sub@example.org>" ];
      };
    };
  };
}
