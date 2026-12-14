# Shared pure helpers for schema validation (schema.nix) and manifest emission (eval.nix).
{ lib }:
rec {
  credentialOf =
    name:
    if lib.hasSuffix ".private" name then
      lib.removeSuffix ".private" name
    else
      lib.removeSuffix ".public" name;

  normalizeSerial =
    serial:
    if
      serial != null
      && builtins.match "[0-9]+" serial != null
      && lib.hasPrefix "0" serial
      && builtins.stringLength serial > 1
    then
      normalizeSerial (lib.removePrefix "0" serial)
    else
      serial;

  generatedOnCard =
    landingsByCredential: name:
    lib.any (landing: landing.recipe == "generate-on-card") (
      lib.attrValues (landingsByCredential.${name} or { })
    );

  referenceNames =
    kind: value:
    if value == null then
      [ ]
    else if lib.isString value then
      [ value ]
    else if lib.isList value then
      value
    else if lib.isAttrs value then
      lib.attrNames value
    else
      throw "${kind} reference resolved to a value of unsupported shape: ${toString value}";

  isPayloadFilename =
    value:
    value != ""
    && !(lib.elem value [
      "."
      ".."
      "metadata"
      ".staging"
      ".pending"
      "inputs.json"
    ])
    && !(lib.hasInfix "/" value)
    && !(lib.hasInfix "\\" value);

  isArtifactName =
    name:
    lib.all (
      segment: isPayloadFilename segment && segment != "current" && !(lib.hasInfix "@" segment)
    ) (lib.splitString "/" name);

  mkEvaluatorSource =
    {
      evalPath,
      nixpkgsLibPath,
      pluginExprs,
      backendNames,
      wrapPlugins ? null,
    }:
    let
      pluginsBlock = ''
        {
          ${lib.concatStringsSep "\n    " (
            lib.mapAttrsToList (name: expr: "${lib.strings.escapeNixIdentifier name} = ${expr};") pluginExprs
          )}
        }
      '';
      pluginsExpr =
        if wrapPlugins == null then
          pluginsBlock
        else
          ''
            import ${wrapPlugins} {
              lib = import ${nixpkgsLibPath};
              plugins = ${pluginsBlock};
            }
          '';
    in
    ''
      { file }:
      (import ${evalPath} {
        lib = import ${nixpkgsLibPath};
        plugins = ${pluginsExpr};
        # Only backend names populate the `vault.provider` enum; runtime backends are not loaded here.
        backends = builtins.listToAttrs (
          map (name: {
            inherit name;
            value = { };
          }) [ ${lib.concatMapStringsSep " " lib.strings.escapeNixString backendNames} ]
        );
      }) { file = /. + file; }
    '';
}
