# The contract a credential plugin's schema module answers to. A plugin declares what it
# can do and what it adds to the declaration language; core never grows a special case
# per plugin (ADR-0012).
{ lib }:
{
  options = {
    purposes = lib.mkOption {
      type = lib.types.listOf (
        lib.types.enum [
          "certification"
          "signing"
          "encryption"
          "authentication"
        ]
      );
      description = ''
        The capabilities this plugin can actually implement. A credential naming a purpose
        outside its plugin's list is refused at evaluation.
      '';
    };

    credential = lib.mkOption {
      type = lib.types.deferredModule;
      default = { };
      description = "Options layered onto every credential whose `type` selects this plugin.";
    };

    schema = lib.mkOption {
      type = lib.types.deferredModule;
      default = { };
      description = ''
        Options this plugin adds to the top level of the schema, for concepts that are not
        credentials -- PGP's `identity` block, for instance.
      '';
    };
  };
}
