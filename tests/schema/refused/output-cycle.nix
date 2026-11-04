let
  base = import ../valid/full.nix;
in
base
// {
  outputs = {
    first = {
      mechanism = "age-encrypt";
      config.material = "second";
      config.recipients = "recipients";
      class = "secret";
    };
    second = {
      mechanism = "age-encrypt";
      config.material = "first";
      config.recipients = "recipients";
      class = "secret";
    };
  };
}
