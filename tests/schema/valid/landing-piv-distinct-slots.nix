let
  base = import ../refused/landing-piv-cross-plugin-collision.nix;
in
base
// {
  landings = base.landings // {
    "alice/age".token = base.landings."alice/age".token // {
      config = base.landings."alice/age".token.config // {
        slot = "83";
      };
    };
  };
}
