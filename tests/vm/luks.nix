{ pkgs, cryptid }:
let
  schema = pkgs.writeText "luks-test-schema.nix" ''
    {
      schemaVersion = 1;
      vault.provider = "luks";
      credentials.backup = {
        type = "age";
        purpose = "encryption";
        policy.maxExposure = "offline";
        policy.rotationCadence = "1y";
        config.algorithm = "x25519";
      };
    }
  '';
in
{
  name = "cryptid-luks";

  nodes.machine = {
    security.sudo.enable = false;
    environment.systemPackages = with pkgs; [
      cryptid
      age
      cryptsetup
      util-linux
      gawk
    ];
    boot.kernelModules = [
      "dm_crypt"
      "loop"
    ];
    virtualisation.memorySize = 2048;
    virtualisation.diskSize = 2048;
  };

  testScript = ''
    import re
    import shlex

    home = "/var/lib/cryptid-test"
    cli = f"NIX_REMOTE=unix:///no-nix-daemon cryptid --home {home} --schema ${schema}"
    initial = "disposable-original-passphrase"
    replacement = "disposable-replacement-passphrase"

    def with_passphrase(passphrase, verb):
        return f"CRYPTID_VAULT_PASSPHRASE={shlex.quote(passphrase)} {cli} vault {verb}"

    machine.start()
    machine.succeed(f"install -d -m 700 {home}")

    with subtest("a wrong passphrase leaves the original generation and permits retry"):
        machine.succeed(with_passphrase(initial, "init"))
        machine.succeed(f"test ! -e {home}/schema")
        before = machine.succeed(f"{cli} vault status").strip()
        assert before.startswith("luks: closed ("), before
        image = before.removeprefix("luks: closed (").removesuffix(")")
        fingerprint = machine.succeed(f"sha256sum {shlex.quote(image)}")
        machine.fail(with_passphrase("wrong-test-passphrase", "open"))
        assert machine.succeed(f"{cli} vault status").strip() == before
        machine.succeed(f"test ! -e {home}/private && test ! -e {home}/.vault-work/vault.img")
        machine.succeed(with_passphrase(initial, "open"))
        machine.succeed(f"mountpoint -q {home}/private && test $(stat -c %a {home}/private) = 700")
        mapper = machine.succeed(f"findmnt --noheadings --output SOURCE --mountpoint {home}/private").strip()
        assert mapper.startswith("/dev/mapper/"), mapper
        machine.succeed(f"{cli} apply backup --yes")
        machine.succeed(f"{cli} proof backup")
        relative = "private/age/backup"
        identity = machine.succeed(f"{cli} path backup.private").strip()
        assert identity.startswith(f"{home}/{relative}/"), identity
        recipient = machine.succeed(f"age-keygen -y {shlex.quote(identity)}")
        machine.succeed(f"{cli} vault close")
        assert machine.succeed(f"sha256sum {shlex.quote(image)}") == fingerprint
        machine.succeed(f"test ! -e {home}/private && test ! -e {shlex.quote(mapper)}")

    with subtest("rekey and recover using the generated native commands"):
        confirmation = shlex.quote(f"{replacement}\n{replacement}\n")
        machine.succeed(f"printf %s {confirmation} | setsid --wait timeout 30 env {with_passphrase(initial, 'rekey')}")
        machine.fail(with_passphrase(initial, "open"))
        recovery = machine.succeed(f"cat {home}/RECOVERY.md")
        opening, _, rest = recovery.partition("## What is inside\n")
        _, _, closing = rest.partition("## Put the container away\n")
        open_block, = re.findall(r"```sh\n(.*?)\n```", opening, flags=re.S)
        close_block, = re.findall(r"```sh\n(.*?)\n```", closing, flags=re.S)
        password = shlex.quote(replacement + "\n")
        machine.succeed(f"printf %s {password} | setsid --wait timeout 30 sh -ec {shlex.quote(open_block)}")
        assert machine.succeed(f"age-keygen -y {shlex.quote(identity)}") == recipient
        machine.succeed(f"echo recovered > {home}/private/recovery-proof")
        close = f"sh -ec {shlex.quote(close_block)}"
        machine.succeed(f"mount -t tmpfs tmpfs {home}/private")
        machine.succeed(f"{cli} vault status | grep -F 'luks: attached but unmounted'")
        machine.succeed(f"if output=$({cli} vault close 2>&1); then exit 1; fi; echo \"$output\" | grep -F 'private mount does not belong'")
        machine.succeed(f"if output=$({close} 2>&1); then exit 1; fi; echo \"$output\" | grep -F 'Vault mount mismatch'")
        machine.succeed(f"umount {home}/private")
        assert machine.succeed(f"age-keygen -y {shlex.quote(identity)}") == recipient
        machine.succeed(close)
        machine.succeed(f"test ! -e {home}/private && test ! -e {home}/.vault-work/vault.img")
        machine.succeed(with_passphrase(replacement, "open"))
        machine.succeed(f"test $(cat {home}/private/recovery-proof) = recovered")
        machine.succeed(f"{cli} proof backup")
        machine.succeed(f"{cli} vault close")
  '';
}
