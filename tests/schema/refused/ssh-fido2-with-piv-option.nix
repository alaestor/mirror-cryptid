let
  base = import ../valid/landing-ssh.nix;
  landing = base.landings."alice/card-login".yubikey-primary;
in
base
// {
  landings."alice/card-login".yubikey-primary = landing // {
    config = landing.config // {
      slot = "9a";
    };
  };
}
