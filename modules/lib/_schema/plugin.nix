# The contract a credential plugin's schema module answers to. A plugin declares what it
{ lib }:
{
  options = {
    diagnostics = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Diagnostic names this plugin emits and operators may configure.";
    };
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
        `config` rather than by the plugin's own name.
      '';
    };

    credentialPayloads = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      description = "Primary payload filenames keyed by private/public credential side.";
    };

    landingPayloads = lib.mkOption {
      type = lib.types.functionTo (lib.types.attrsOf lib.types.str);
      default = _: { };
      description = "Primary payload filenames keyed by secret/public side for an evaluated landing.";
    };

    landingInputs = lib.mkOption {
      type = lib.types.functionTo (lib.types.listOf lib.types.str);
      default = _: [ ];
      description = "Additional artifact dependencies of a landing, declared by its plugin.";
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
        is declared about it. Core never learns what the relation means.
      '';
    };

    schema = lib.mkOption {
      type = lib.types.deferredModule;
      default = { };
      description = ''
        Assertions this plugin contributes at the top level of the schema, over concepts
        that span more than one credential -- a group's mutual-encryptability, for
        instance. The top level is core's own vocabulary (`devices`, `identities`,
        `groups`, `outputs`); a plugin no longer declares options here, only `config.assertions`.
      '';
    };

    recipes = lib.mkOption {
      type = lib.types.attrsOf lib.types.deferredModule;
      default = { };
      description = ''
        The named recipes this plugin publishes: an operation over declared
        ingredients that produces a declared output together with a proof that the output
        is what it claims. A group selects one by name; selecting a name no plugin
        publishes is refused at evaluation, which is the entire reason this menu lives
        here and nowhere else -- not in `describe`, which would be a two-copies failure.
        Each recipe's module contributes whatever qualifying options an
        ingredient may carry -- empty for a recipe that takes its members unqualified.
      '';
    };

    mechanisms = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.submodule {
          options = {
            payload = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              description = "The primary output filename, distinct from bookkeeping.";
            };
            derived = lib.mkOption {
              type = lib.types.bool;
              default = false;
              description = ''
                Whether this output can be rebuilt automatically when a declared input
                changes. Generative work must be explicitly selected.
              '';
            };
            config = lib.mkOption {
              type = lib.types.deferredModule;
              default = { };
              description = ''
                The mechanism's own arguments, nested under `outputs.<name>.config` the
                way a credential's plugin-owned options already are.
              '';
            };

            references = lib.mkOption {
              type = lib.types.listOf (lib.types.listOf lib.types.str);
              default = [ ];
              description = ''
                Attribute paths into this mechanism's `config` that name another declared
                artifact -- `references` above, one level down. `outputs.<name>.inputs` is
                derived by resolving each path the same way `references` already is, and
                folded into the one dependency graph, so an output naming an undeclared
                artifact or completing a cycle is refused exactly like a credential
                reference is. A path absent from this list is never an
                edge, however artifact-shaped its value looks -- core does not guess.
              '';
            };
          };
        }
      );
      default = { };
      description = ''
        The named mechanisms this plugin publishes: a transformation over
        declared artifacts, selected by `outputs.<name>.mechanism`. Selecting a name no
        plugin publishes is refused at evaluation -- the same unrepresentable-selection
        argument `recipes` above makes for a group's `recipe`.
      '';
    };

    landing = lib.mkOption {
      type = lib.types.deferredModule;
      default = { };
      description = ''
        Options nested under `config` on every landing whose credential resolves to this
        plugin -- the applet's own vocabulary (`touchPolicy`, `slot`, ...), in the same
        `config` layering a credential's plugin-owned options already use. A landing's
        shape does not vary with its `recipe`, so unlike
        a group's ingredient this is one fixed module, not one per recipe.
      '';
    };

    landingHasSecret = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Whether this plugin's landing writes a `secret`-class stub at all. True for every
        plugin but `pgp`: `oct` keeps no keyring of its own to
        derive a stub from, so a `pgp` landing's artifacts live wholly on the `public`
        side. What lets `modules/lib/_schema/eval.nix` flatten a landing's addressable
        names, `.secret`/`.public`, without core learning a per-plugin case to do it --
        the plugin declares the fact, core reads it uniformly.
      '';
    };

    landingResources = lib.mkOption {
      type = lib.types.functionTo (lib.types.listOf (lib.types.attrsOf lib.types.str));
      default = _: [ ];
      description = ''
        A function from { landing, credential } to physical resource claims as
        { applet, slot } records. Both inputs are evaluated schema declarations.
        Evaluation combines each claim with the declared device serial and refuses
        duplicate ownership across plugins and logical device names.
      '';
    };

    landingRecipes = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = ''
        The names a landing of this plugin's credentials may give `recipe`:
        `generate-on-card`, `copy-to-card`, and so on. Naming one absent from
        this list is refused at evaluation -- the same unrepresentable-recipe refusal a
        group's `recipe` already gets, just keyed by the credential's `type` instead of by
        the members' shared one.
      '';
    };
  };
}
