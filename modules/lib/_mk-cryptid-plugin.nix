# The builder every plugin package — first-party or third-party — is expected to use
{ lib }:
{
  name,
  module,
}:
drv:
let
  validated = import ./_plugin-name.nix name;
in
drv.overrideAttrs (old: {
  pname = "cryptid-plugin-${validated}";
  postInstall = ''
    ${old.postInstall or ""}
    install -D -m444 ${lib.escapeShellArg "${module}"} "$out/share/cryptid/${validated}/plugin.nix"
  '';
})
