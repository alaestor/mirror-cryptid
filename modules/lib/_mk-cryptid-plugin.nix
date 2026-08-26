# The builder every plugin package — first-party or third-party — is expected to use
# (ADR-0041). Given a name and a schema module, it wraps an already-built package so its
# output also carries `share/cryptid/<name>/plugin.nix`, and names the package itself
# `cryptid-plugin-<name>` — the one and only source of the name, load-bearing twice over
# as both the `type` enum entry and the `$PATH` executable convention (ADR-0021). A
# package built this way cannot end up with a missing, duplicated, or misplaced schema
# module: the path is fixed by construction, not by a convention an author has to get
# right by hand.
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
