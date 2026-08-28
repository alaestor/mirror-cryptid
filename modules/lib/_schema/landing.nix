# One credential's residence on one device: `recipe`, core's own field, and a
# plugin-owned `config` layered inside it exactly the way a credential's already is
# (ADR-0037, ADR-0064). The shape here is fixed regardless of which recipe is selected
# (ADR-0065's rejected alternative was branching `config` on an `origin` field) -- so
# unlike a group's ingredient, `config`'s module never varies with `recipe`.
{
  lib,
  pluginLanding,
}:
{
  options = {
    recipe = lib.mkOption {
      type = lib.types.str;
      description = ''
        The published recipe this landing is produced by (ADR-0065): `generate-on-card`
        (entropy consumed on the token, no copy ever existed off it) or `copy-to-card`
        (material that exists elsewhere, copied here without disturbing the original).
        No default. Naming one the credential's plugin does not publish, and generating
        on-card for a second landing of one credential, are both refused at evaluation --
        see the top level's `landings` assertions.
      '';
    };

    config = lib.mkOption {
      type = lib.types.submoduleWith { modules = [ pluginLanding ]; };
      default = { };
      description = ''
        The owning plugin's own options for this landing, in the applet's own
        vocabulary -- `touchPolicy`, and whatever else that plugin's landing declares.
        Core validates the block's shape through the plugin's module and reads nothing
        inside it.
      '';
    };
  };
}
