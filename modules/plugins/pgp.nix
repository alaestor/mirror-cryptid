# The PGP credential plugin. Registering the module is what puts `pgp` in the `type` enum;
# its rules and executable arrive with 08-pgp-primary.
{
  flake.modules.cryptidPlugin.pgp = {
    # An OpenPGP key can carry any of the four capabilities as key flags.
    purposes = [
      "certification"
      "signing"
      "encryption"
      "authentication"
    ];

    credential =
      { lib, ... }:
      {
        options.expiry = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = ''
            The expiry OpenPGP itself carries, which is a different thing from
            `rotationCadence`: this one is enforced by every implementation that reads the
            key, that one is cryptid's policy about when to act. A PGP-native concept, so
            it lives here rather than in the shared base.
          '';
        };
      };

    schema =
      {
        lib,
        config,
        credentials,
        ...
      }:
      {
        options.identity = lib.mkOption {
          default = { };
          description = ''
            A person or role, and the certification key that speaks for them. This is PGP's
            hard relation -- a primary certifies its subkeys -- and it has no meaning
            outside this plugin.
          '';
          type = lib.types.attrsOf (
            lib.types.submodule {
              options = {
                userids = lib.mkOption {
                  type = lib.types.listOf lib.types.str;
                  description = "The user IDs the primary key is certified under.";
                };

                primary = lib.mkOption {
                  type = lib.types.str;
                  description = ''
                    The declared credential that certifies for this identity. A reference,
                    never an inline declaration: every credential is declared once, in
                    `credentials`.
                  '';
                };
              };
            }
          );
        };

        config.assertions = lib.concatLists (
          lib.mapAttrsToList (name: identity: [
            {
              assertion = credentials ? ${identity.primary};
              message = "identity '${name}' names primary '${identity.primary}', which is not declared";
            }
            {
              assertion =
                !(credentials ? ${identity.primary})
                || (
                  credentials.${identity.primary}.type == "pgp"
                  && credentials.${identity.primary}.purpose == "certification"
                );
              message = "identity '${name}' names primary '${identity.primary}', which is not a certification-purpose pgp credential";
            }
            {
              assertion = identity.userids != [ ];
              message = "identity '${name}' declares no user IDs";
            }
          ]) config.identity
        );
      };
  };
}
