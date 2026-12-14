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
      schemaHelpers = import ../lib/_schema/helpers.nix { inherit lib; };

      # All evaluator imports live under one allowlisted directory.
      evaluatorSource = pkgs.writeText "cryptid-schema-eval.nix" (
        schemaHelpers.mkEvaluatorSource {
          evalPath = "./schema/eval.nix";
          nixpkgsLibPath = "./nixpkgs-lib";
          pluginExprs = lib.mapAttrs (name: _: "./plugins/${name}.nix") plugins;
          backendNames = lib.attrNames backends;
        }
      );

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
          cmp = pkgs.diffutils;
          grep = pkgs.gnugrep;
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
          # A LUKS container needs `mkfs.ext4` and mount utilities to create and mount its filesystem.
          "mkfs.ext4" = pkgs.e2fsprogs;
          mount = pkgs.util-linux;
          mountpoint = pkgs.util-linux;
          umount = pkgs.util-linux;
          awk = pkgs.gawk;
          age = pkgs.age;
          age-keygen = pkgs.age;
          age-plugin-yubikey = pkgs.age-plugin-yubikey;
          # Used by `plugin_age` to generate ML-KEM-768 keys for `tagpq` PIV landings.
          openssl = pkgs.openssl;
          # Core evaluates the app home's schema at runtime using `nix-instantiate`.
          nix-instantiate = pkgs.nix;
          # The age-tarball backend's container is a tarball, so `tar` is part of its toolchain.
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

          # Plugins directly import cryptography (PIV hybrid / X.509) and yubikey-manager (PIV/FIDO/PC/SC).
          dependencies = [
            pkgs.python3Packages.cryptography
            pkgs.yubikey-manager
          ];

          makeWrapperArgs = [
            "--prefix"
            "PATH"
            ":"
            (lib.makeBinPath (
              lib.unique (lib.attrValues (config.cryptid.tools // config.cryptid.ceremonyTools))
            ))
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
            "cryptid.cards"
            "cryptid.plugin_age"
            "cryptid.plugin_age.piv_hybrid"
            "cryptid.plugin_pgp"
            "cryptid.plugin_ssh"
            "cryptid.plugin_ssh.piv"
            "cryptid.plugin_yubikey"
          ];

          meta = {
            description = "Declarative credential lifecycle management";
            mainProgram = "cryptid";
            platforms = lib.platforms.linux;
          };
        };

        packages.ceremony =
          let
            helperBins = pkgs.runCommandLocal "cryptid-ceremony-helpers" { } ''
              mkdir -p "$out/bin"
              install -m 755 ${../../helpers/legacy-migration.sh} "$out/bin/cryptid-legacy-migration"
              install -m 755 ${../../helpers/fido-askpass.sh} "$out/bin/cryptid-fido-askpass"
              install -m 755 ${../../helpers/reset-secondary-applets.sh} "$out/bin/cryptid-reset-secondary-applets"
            '';
          in
          pkgs.buildEnv {
            name = "cryptid-ceremony";
            paths = lib.unique (
              [
                config.packages.cryptid
                helperBins
              ]
              ++ lib.attrValues (config.cryptid.tools // config.cryptid.ceremonyTools)
            );
          };

        packages.default = config.packages.cryptid;
      };
    };
}
