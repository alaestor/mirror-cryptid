let
  base = import ./age-encrypt-seals-to-no-openable-recipient.nix;
in
base
// {
  groups.host-only = base.groups.host-only // {
    members = [
      "builder-key.public"
      "alice/primary.public"
    ];
  };
  outputs.sealed = base.outputs.sealed // {
    config = base.outputs.sealed.config // {
      material = "alice/primary.private";
    };
  };
}
