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

    references = lib.mkOption {
      type = lib.types.listOf (lib.types.listOf lib.types.str);
      default = [ ];
      description = ''
        Attribute paths into this plugin's `config` block that name another declared
        credential -- PGP's future `certifiedBy` on a subkey, naming the primary that
        certifies it, is the motivating case. Core resolves each path against the value it
        finds there and validates the result with the same `declared` predicate
        `outputs.inputs` uses, folding the edges into the one dependency graph so cycle
        refusal reaches credentials too. Cardinality is read from the value's shape --
        `null` contributes no edge, a string one, a list or attribute set many -- nothing
        is declared about it. Core never learns what the relation means (ADR-0040).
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

    recipes = lib.mkOption {
      type = lib.types.attrsOf lib.types.deferredModule;
      default = { };
      description = ''
        The named recipes this plugin publishes (ADR-0048): an operation over declared
        ingredients that produces a declared output together with a proof that the output
        is what it claims. A group selects one by name; selecting a name no plugin
        publishes is refused at evaluation, which is the entire reason this menu lives
        here and nowhere else -- not in `describe`, which would be the two-copies failure
        ADR-0043 named. Each recipe's module contributes whatever qualifying options an
        ingredient may carry -- empty for a recipe that takes its members unqualified.
      '';
    };

    landing = lib.mkOption {
      type = lib.types.deferredModule;
      default = { };
      description = ''
        Options nested under `config` on every landing whose credential resolves to this
        plugin -- the applet's own vocabulary (`touchPolicy`, `slot`, ...), in the same
        `config` layering a credential's plugin-owned options already use (ADR-0037,
        ADR-0064). A landing's shape does not vary with its `recipe` (ADR-0065), so unlike
        a group's ingredient this is one fixed module, not one per recipe.
      '';
    };

    landingRecipes = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = ''
        The names a landing of this plugin's credentials may give `recipe`
        (ADR-0065): `generate-on-card`, `copy-to-card`, and so on. Naming one absent from
        this list is refused at evaluation -- the same unrepresentable-recipe refusal a
        group's `recipe` already gets, just keyed by the credential's `type` instead of by
        the members' shared one.
      '';
    };
  };
}
