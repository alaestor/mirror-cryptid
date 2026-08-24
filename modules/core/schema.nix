# The two module classes plugins and backends register themselves under, and the enums
# derived from them.
{ config, lib, ... }:
{
  # Declared here so the classes exist even in a build composed with neither.
  flake.modules = {
    cryptidPlugin = { };
    cryptidBackend = { };
  };

  # The composed set's `attrNames` *is* the enum: adding a plugin or a backend means
  # writing a module, never editing a list. See ADR-0022 and ADR-0016.
  flake.lib = {
    credentialTypes = lib.attrNames config.flake.modules.cryptidPlugin;
    vaultProviders = lib.attrNames config.flake.modules.cryptidBackend;
  };
}
