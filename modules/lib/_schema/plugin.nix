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
      description = ''
        Options nested under `config` on every credential whose `type` selects this plugin.
        A credential is exactly one plugin's, so the block is keyed by the fixed word
        `config` rather than by the plugin's own name (ADR-0037).
      '';
    };

    schema = lib.mkOption {
      type = lib.types.deferredModule;
      default = { };
      description = ''
        Assertions this plugin contributes at the top level of the schema, over concepts
        that span more than one credential -- a group's mutual-encryptability, for
        instance. The top level is core's own vocabulary (`devices`, `identities`,
        `groups`, `outputs`); a plugin no longer declares options here, only `config.assertions`
        (ADR-0039).
      '';
    };
  };
}
