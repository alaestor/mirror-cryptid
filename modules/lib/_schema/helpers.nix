# Shared pure helpers for schema validation (schema.nix) and manifest emission (eval.nix).
{ lib }:
rec {
  credentialOf =
    name:
    if lib.hasSuffix ".private" name then
      lib.removeSuffix ".private" name
    else
      lib.removeSuffix ".public" name;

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
}
