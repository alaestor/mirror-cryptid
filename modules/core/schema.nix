# The two module classes plugins and backends register themselves under, and the enums
{ config, lib, ... }:
{
  # A plugin registers its schema module by *path*, not inline, but this registry is no
  # / `cryptid.thirdparty-plugins` below, both `listOf package`. This one survives as a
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
    flake.lib = {
      credentialTypes = lib.attrNames config.flake.modules.cryptidPlugin;
      vaultProviders = lib.attrNames config.flake.modules.cryptidBackend;
    };

    perSystem =
      { config, lib, ... }:
      let
        pluginPrefix = "cryptid-plugin-";

        pluginName =
          pkg:
          if lib.hasPrefix pluginPrefix pkg.pname then
            lib.removePrefix pluginPrefix pkg.pname
          else
            throw "cryptid: plugin package '${pkg.pname}' is not named `${pluginPrefix}<name>` (ADR-0041)";

        composed = config.cryptid.official-plugins ++ config.cryptid.thirdparty-plugins;
        allNamed = composed ++ config.cryptid.device-plugins;
        names = map pluginName allNamed;
        duplicated = lib.unique (lib.subtractLists (lib.unique names) names);
      in
      {
        options.cryptid.official-plugins = lib.mkOption {
          type = lib.types.listOf lib.types.package;
          default = [
            config.packages.cryptid-plugin-pgp
            config.packages.cryptid-plugin-age
            config.packages.cryptid-plugin-ssh
            # `qrencode` owns no format and has no plugin of its own yet, but its
            config.packages.cryptid-plugin-qrencode
          ];
          description = ''
            First-party plugin packages, each carrying both halves — executable and schema
            module — per ADR-0041. Composed with `thirdparty-plugins`; the split between
            the two lists is purely ergonomic and has no mechanical meaning (see the ADR).
          '';
        };

        options.cryptid.thirdparty-plugins = lib.mkOption {
          type = lib.types.listOf lib.types.package;
          default = [ ];
          description = "Third-party plugin packages, composed alongside `official-plugins`.";
        };

        options.cryptid.device-plugins = lib.mkOption {
          type = lib.types.listOf lib.types.package;
          default = [ ];
          description = ''
            Device plugin packages (docs/plugins.md#device-plugins-the-token-itself) --
            found on the composed `$PATH` exactly like a credential plugin, but never fed
            to the schema evaluator's `plugins` argument, because that set doubles as the
            credential `type` enum (ADR-0022) and a device is not one. Not built with
            `mkCryptidPlugin` (ADR-0041's builder always attaches a `type`-enum schema
            module), for the same reason.
          '';
        };

        options.cryptid.pluginPackages = lib.mkOption {
          type = lib.types.listOf lib.types.package;
          default =
            if duplicated == [ ] then
              composed
            else
              throw "cryptid: two composed plugin packages share the name(s) ${lib.concatStringsSep ", " duplicated} (ADR-0041)";
          description = ''
            `official-plugins ++ thirdparty-plugins`, asserted collision-free by name
            (also against `device-plugins`, since all three land on the same `$PATH`) at
            the point they compose — no building required, since `pname` is a plain
            derivation attribute. What the generated schema evaluator is built from; see
            `devicePluginPackages` for the sibling list the composed `$PATH` also draws on.
          '';
        };

        options.cryptid.devicePluginPackages = lib.mkOption {
          type = lib.types.listOf lib.types.package;
          default =
            if duplicated == [ ] then
              config.cryptid.device-plugins
            else
              throw "cryptid: two composed plugin packages share the name(s) ${lib.concatStringsSep ", " duplicated} (ADR-0041)";
          description = ''
            `device-plugins`, asserted collision-free the same way `pluginPackages` is.
            The composed `$PATH` is `pluginPackages ++ devicePluginPackages`; only the
            former is also the schema evaluator's `type` enum.
          '';
        };
      };
  };
}
