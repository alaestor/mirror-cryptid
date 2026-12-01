# Cryptid, its built-in plugins, and their pinned toolchain.
top@{ ... }:
{
  perSystem =
    {
      pkgs,
      lib,
      config,
      ...
    }:
    let
      backends = top.config.flake.modules.cryptidBackend;

      plugins = lib.filterAttrs (_: schema: schema != null) (import ../plugins/_registry.nix);

      # All evaluator imports live under one allowlisted directory.
      evaluatorSource = pkgs.writeText "cryptid-schema-eval.nix" ''
        { file }:
        (import ./schema/eval.nix {
          lib = import ./nixpkgs-lib;
          plugins = {
            ${lib.concatStringsSep "\n            " (
              lib.mapAttrsToList (
                name: _: "${lib.strings.escapeNixIdentifier name} = ./plugins/${name}.nix;"
              ) plugins
            )}
          };
          # Only the names of these are the `vault.provider` enum; the backends themselves
          backends = builtins.listToAttrs (
            map (name: {
              inherit name;
              value = { };
            }) [ ${lib.concatMapStringsSep " " (name: "\"${name}\"") (lib.attrNames backends)} ]
          );
        }) { file = /. + file; }
      '';

      evaluator = pkgs.runCommandLocal "cryptid-schema-evaluator" { } ''
        mkdir -p "$out/plugins"
        cp ${evaluatorSource} "$out/eval.nix"
        cp --recursive ${pkgs.path}/lib "$out/nixpkgs-lib"
        cp --recursive ${../lib/_schema} "$out/schema"
        ${lib.concatStringsSep "\n" (
          lib.mapAttrsToList (name: schema: ''cp ${schema} "$out/plugins/${name}.nix"'') plugins
        )}
      '';
    in
    {
      options.cryptid.tools = lib.mkOption {
        type = lib.types.attrsOf lib.types.package;
        description = ''
          The pinned toolchain, keyed by the binary name cryptid invokes. Pinning lives
          here, in how the build composes `$PATH`; cryptid's own code only ever performs
          an ordinary lookup by name.
        '';
      };

      options.cryptid.schemaEvaluator = lib.mkOption {
        type = lib.types.package;
        description = ''
          The generated schema evaluator: the composed plugin and backend sets, baked in,
          against which any schema file is checked. `cryptid`'s own wrapper points
          `CRYPTID_SCHEMA_EVALUATOR` at it, and `checks.unit` shells out to the same
          derivation so it exercises the real runtime path.
        '';
      };

      options.cryptid.ceremonyTools = lib.mkOption {
        type = lib.types.attrsOf lib.types.package;
        description = "Producer executables used by the shipped protocol and its simulator.";
      };

      config = {
        cryptid.schemaEvaluator = evaluator;

        cryptid.ceremonyTools = {
          diceware = pkgs.diceware;
          openssl = pkgs.openssl;
          shuf = pkgs.coreutils;
          stty = pkgs.coreutils;
        };

        cryptid.tools = {
          # Native PGP subkey filtering is shared with standalone shell recipes.
          sh = pkgs.bash;
          bash = pkgs.bash;
          chmod = pkgs.coreutils;
          ln = pkgs.coreutils;
          mkdir = pkgs.coreutils;
          mktemp = pkgs.coreutils;
          rm = pkgs.coreutils;
          sq = pkgs.sequoia-sq;
          oct = pkgs.openpgp-card-tools;
          sqop = pkgs.sequoia-sqop;
          gpg = pkgs.gnupg;
          gpgconf = pkgs.gnupg;
          cryptsetup = pkgs.cryptsetup;
          # A LUKS container is useless without a filesystem in it and a way to attach
          "mkfs.ext4" = pkgs.e2fsprogs;
          mount = pkgs.util-linux;
          mountpoint = pkgs.util-linux;
          umount = pkgs.util-linux;
          awk = pkgs.gawk;
          age = pkgs.age;
          age-keygen = pkgs.age;
          age-plugin-yubikey = pkgs.age-plugin-yubikey;
          # Core evaluates the app home's schema at runtime rather than carrying a copy
          nix-instantiate = pkgs.nix;
          # The age-tarball backend's container is a tarball, so `tar` is its toolchain
          tar = pkgs.gnutar;
          ssh-keygen = pkgs.openssh;
          fido2-token = pkgs.libfido2;
          ykman = pkgs.yubikey-manager;
          yubico-piv-tool = pkgs.yubico-piv-tool;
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

          # The SSH plugin uses the vendor library to enumerate FIDO devices.
          dependencies = [ pkgs.yubikey-manager ];

          makeWrapperArgs = [
            "--prefix"
            "PATH"
            ":"
            (lib.makeBinPath (lib.attrValues config.cryptid.tools))
            "--set"
            "CRYPTID_PLUGIN_DIR"
            "${placeholder "out"}/bin"
            "--set"
            "CRYPTID_SCHEMA_EVALUATOR"
            "${evaluator}/eval.nix"
            "--set"
            "CRYPTID_YKCS11_MODULE"
            "${pkgs.yubico-piv-tool}/lib/libykcs11.so"
          ];

          pythonImportsCheck = [
            "cryptid"
            "cryptid.plugin_age"
            "cryptid.plugin_pgp"
            "cryptid.plugin_ssh"
            "cryptid.plugin_yubikey"
          ];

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
