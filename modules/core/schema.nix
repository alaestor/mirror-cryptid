# The two module classes plugins and backends register themselves under, and the enums
# derived from them.
{ config, lib, ... }:
{
  # A plugin registers its schema module by *path*, not inline. The module set below is
  # derived from these, so registration stays one declaration; the path is kept because the
  # generated runtime schema evaluator has to reach the module from outside this flake, and
  # `deferredModule` coercion would have swallowed it. A backend registers nothing but its
  # name — its implementation is Python inside core (ADR-0027) — so it needs no equivalent.
  options.cryptid.plugins = lib.mkOption {
    type = lib.types.attrsOf lib.types.path;
    default = { };
    description = "Composed credential plugins, each naming its schema module by path.";
  };

  config = {
    # Declared here so the classes exist even in a build composed with neither.
    flake.modules = {
      cryptidPlugin = config.cryptid.plugins;
      cryptidBackend = { };
    };

    # The composed set's `attrNames` *is* the enum: adding a plugin or a backend means
    # writing a module, never editing a list. See ADR-0022 and ADR-0016.
    flake.lib = {
      credentialTypes = lib.attrNames config.flake.modules.cryptidPlugin;
      vaultProviders = lib.attrNames config.flake.modules.cryptidBackend;
    };
  };
}
