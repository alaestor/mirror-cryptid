# The cryptid core package, and the pinned toolchain it runs against.
{
  perSystem =
    {
      pkgs,
      lib,
      config,
      ...
    }:
    {
      options.cryptid.tools = lib.mkOption {
        type = lib.types.attrsOf lib.types.package;
        description = ''
          The pinned toolchain, keyed by the binary name cryptid invokes. Pinning lives
          here, in how the build composes `$PATH`; cryptid's own code only ever performs
          an ordinary lookup by name. See docs/tooling.md.
        '';
      };

      config = {
        cryptid.tools = {
          sq = pkgs.sequoia-sq;
          oct = pkgs.openpgp-card-tools;
          sqop = pkgs.sequoia-sqop;
          cryptsetup = pkgs.cryptsetup;
          # A LUKS container is useless without a filesystem in it and a way to attach
          # that filesystem, so the vault backend's toolchain is these three as much as
          # it is cryptsetup.
          "mkfs.ext4" = pkgs.e2fsprogs;
          mount = pkgs.util-linux;
          umount = pkgs.util-linux;
          age = pkgs.age;
          age-plugin-yubikey = pkgs.age-plugin-yubikey;
          # The age-tarball backend's container is a tarball, so `tar` is its toolchain
          # for the same reason `mkfs.ext4` is the LUKS backend's.
          tar = pkgs.gnutar;
          ssh-keygen = pkgs.openssh;
          ykman = pkgs.yubikey-manager;
          paperkey = pkgs.paperkey;
          qrencode = pkgs.qrencode;
        };

        packages.cryptid = pkgs.python3Packages.buildPythonApplication {
          pname = "cryptid";
          version = "0.0.0";
          pyproject = true;

          src = lib.fileset.toSource {
            root = ../..;
            fileset = lib.fileset.unions [
              ../../src
              ../../pyproject.toml
            ];
          };

          build-system = [ pkgs.python3Packages.setuptools ];

          # Core is standard library only (ADR-0020). A third-party library here is a
          # decision, not a convenience: this list staying empty is the point.
          dependencies = [ ];

          makeWrapperArgs = [
            "--prefix"
            "PATH"
            ":"
            (lib.makeBinPath (lib.attrValues config.cryptid.tools))
          ];

          pythonImportsCheck = [ "cryptid" ];

          meta = {
            description = "Declarative credential lifecycle management";
            mainProgram = "cryptid";
            platforms = lib.platforms.linux;
          };
        };

        packages.default = config.packages.cryptid;
      };
    };
}
