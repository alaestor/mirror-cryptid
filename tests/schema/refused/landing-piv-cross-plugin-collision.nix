let
  base = import ../valid/landing-ssh-piv.nix;
in
base
// {
  credentials = base.credentials // {
    "alice/age" = {
      type = "age";
      purpose = "encryption";
      policy.maxExposure = "hardware";
      policy.rotationCadence = "1y";
      config.algorithm = "x25519";
    };
  };
  landings = {
    "alice/piv-sign".token = base.landings."alice/piv-sign".token // {
      config = base.landings."alice/piv-sign".token.config // {
        slot = "82";
      };
    };
    "alice/age".token = {
      recipe = "generate-on-card";
      config = {
        type = "tag";
        slot = "82";
        pinPolicy = "once";
        touchPolicy = "always";
      };
    };
  };
}
