# The `qrencode` mechanism's schema module. Not a credential plugin in the ordinary sense
# -- `purposes` is empty, so no credential can ever select `type = "qrencode"`, which is
# the point: `qrencode` owns no format (ADR-0071's `<plugin>-<mechanism>` naming rule
# applies only to a mechanism a format plugin owns), so it gets a bare-named menu entry of
# its own rather than living under someone else's name. This is that menu's home, decided
# by plan/12-sealing-host-material's task 01: the mechanism has nowhere else to be
# published before it has a plugin of its own, and an unpublished `qrencode` would refuse
# every fixture that names it the moment `mechanism` became menu-checked.
{
  purposes = [ ];

  # ADR-0078: a QR rendering of whatever artifact it is handed -- typically a paper
  # backup's own output, per `full.nix`'s worked example. The transformation itself is
  # unbuilt, same as `pgp-paperkey`'s.
  mechanisms.qrencode = {
    config =
      { lib, ... }:
      {
        options.material = lib.mkOption {
          type = lib.types.str;
          description = "The artifact being rendered.";
        };
      };
    references = [ [ "material" ] ];
  };
}
