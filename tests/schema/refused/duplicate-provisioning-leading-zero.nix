let
  base = import ./duplicate-provisioning.nix;
in
base
// {
  devices = base.devices // {
    second = base.devices.second // {
      serial = "012345678";
    };
  };
}
