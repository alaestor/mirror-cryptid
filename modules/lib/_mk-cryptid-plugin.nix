# The builder every plugin package — first-party or third-party — is expected to use
{ lib }:
{
  name,
  module,
}:
drv:
drv.overrideAttrs (old: {
  pname = "cryptid-plugin-${name}";
  postInstall = ''
    ${old.postInstall or ""}
    install -D -m444 ${module} "$out/share/cryptid/${name}/plugin.nix"
  '';
})
