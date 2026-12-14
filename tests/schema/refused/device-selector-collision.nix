let
  base = import ./cross-kind-collision.nix;
in
{
  inherit (base) schemaVersion vault;
  credentials.token = base.credentials.same;
  devices.token = {
    serial = "12345678";
    provision.piv.pins = {
      pin.prompt = true;
      puk.prompt = true;
      management-key.prompt = true;
    };
  };
}
