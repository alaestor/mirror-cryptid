# The two module classes plugins and backends register themselves under, and the enums
# derived from them.
{ config, lib, ... }:
{
  # A plugin registers its schema module by *path*, not inline, but this registry is no
  # longer what the runtime evaluator reads (ADR-0041) — that is `cryptid.official-plugins`
  # / `cryptid.thirdparty-plugins` below, both `listOf package`. This one survives as a
  # second, deliberately separate, pure-eval-only registry: `checks.schema`'s fixture
  # corpus and `flake.lib.evalSchema` evaluate a plugin's schema module directly, at bare
  # Nix-evaluation time, and merge in synthetic test-only plugins no package will ever
  # ship, which a package's `share/` output can't do without forcing a build (genuine
  # import-from-derivation). A backend registers nothing but its name — its
  # implementation is Python inside core (ADR-0027) — so it needs no equivalent.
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

    perSystem =
      { config, lib, ... }:
      let
        # `pname` is the name's one source (ADR-0041): it's known without building
        # anything, which is the whole point — `readDir`ing a package's `share/` output
        # would be import-from-derivation.
        pluginPrefix = "cryptid-plugin-";

        pluginName =
          pkg:
          if lib.hasPrefix pluginPrefix pkg.pname then
            lib.removePrefix pluginPrefix pkg.pname
          else
            throw "cryptid: plugin package '${pkg.pname}' is not named `${pluginPrefix}<name>` (ADR-0041)";

        composed = config.cryptid.official-plugins ++ config.cryptid.thirdparty-plugins;
        names = map pluginName composed;
        duplicated = lib.unique (lib.subtractLists (lib.unique names) names);
      in
      {
        options.cryptid.official-plugins = lib.mkOption {
          type = lib.types.listOf lib.types.package;
          default = [
            config.packages.cryptid-plugin-pgp
            config.packages.cryptid-plugin-age
            config.packages.cryptid-plugin-ssh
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

        options.cryptid.pluginPackages = lib.mkOption {
          type = lib.types.listOf lib.types.package;
          default =
            if duplicated == [ ] then
              composed
            else
              throw "cryptid: two composed plugin packages share the name(s) ${lib.concatStringsSep ", " duplicated} (ADR-0041)";
          description = ''
            `official-plugins ++ thirdparty-plugins`, asserted collision-free by name at
            the point they compose — no building required, since `pname` is a plain
            derivation attribute. What the generated schema evaluator and the composed
            `$PATH` are built from.
          '';
        };
      };
  };
}
