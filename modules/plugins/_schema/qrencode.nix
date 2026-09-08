# The `qrencode` mechanism's schema module. Not a credential plugin in the ordinary sense
# -- `purposes` is empty, so no credential can ever select `type = "qrencode"`, which is
{
  purposes = [ ];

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
