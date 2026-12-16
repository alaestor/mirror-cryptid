{
  pkgs,
  lib,
  cryptid,
  cryptidWithTools,
  hardwareDoubleReader,
  schemaEvaluator,
}:
let
  pqSchema = import ../migration-pq-schema.nix;

  vmSchemaJson = pkgs.writeText "migration-vm-schema.json" (
    builtins.toJSON (
      pqSchema
      // {
        devices = lib.mapAttrs (_: d: d // { serial = "12345678"; }) pqSchema.devices;
      }
    )
  );

  vmSchema = pkgs.runCommandLocal "migration-vm-schema" { } ''
    mkdir -p "$out"
    cp ${vmSchemaJson} "$out/declaration.json"
    printf '%s\n' 'builtins.fromJSON (builtins.readFile ./declaration.json)' > "$out/default.nix"
  '';

  readerConfDir = pkgs.runCommandLocal "migration-vm-reader-conf" { } ''
    mkdir -p "$out"
    sed 's/^FRIENDLYNAME.*/FRIENDLYNAME "Yubico YubiKey OTP+FIDO+CCID"/' \
      ${pkgs.vsmartcard-vpcd}/etc/reader.conf.d/vpcd > "$out/vpcd"
  '';

  emptyDropDir = pkgs.runCommandLocal "migration-vm-empty-dropdir" { } ''
    mkdir -p "$out"
  '';

  simulatedSshAskpass = pkgs.writeShellApplication {
    name = "cryptid-simulated-ssh-askpass";
    text = ''
      printf '%s\n' "''${CRYPTID_SIMULATED_FIDO2_PIN:-123456}"
    '';
  };

  importer = pkgs.writeShellScript "cryptid-vm-migration-importer" (
    builtins.readFile ../../helpers/legacy-migration.sh
  );
  seed = pkgs.writeShellScript "cryptid-vm-migration-seed" (
    builtins.readFile ../../helpers/seed-synthetic-migration.sh
  );
  check = pkgs.writeShellScript "cryptid-vm-migration-check" (
    builtins.readFile ../../helpers/check-synthetic-migration.sh
  );

  ceremonyScript = pkgs.writeShellApplication {
    name = "cryptid-vm-migration-ceremony";
    runtimeInputs = [
      cryptidWithTools
      pkgs.coreutils
      pkgs.cryptsetup
      pkgs.expect
      pkgs.gawk
      pkgs.gnugrep
      pkgs.jq
      pkgs.nix
      pkgs.util-linux
    ];
    text = ''
      set -euo pipefail

      export HOME=/tmp/mig
      install -d -m 700 "$HOME"
      export CRYPTID_HOME=/var/lib/cryptid-migration
      export CRYPTID_RUN=${lib.getExe cryptid}
      export CRYPTID_VAULT_PASSPHRASE=disposable-vm-migration-passphrase
      export CRYPTID_SIMULATION_SYNTHETIC=1
      export CRYPTID_MIGRATION_IMPORT_SSH_BG=0
      export CRYPTID_MIGRATION_IMPORTER=${importer}
      export NIX_REMOTE=unix:///no-nix-daemon
      export NIX_STATE_DIR=/tmp/mig/nix-state
      export PCSCLITE_CSOCK_NAME=/run/pcscd/pcscd.comm
      export SSH_ASKPASS=${lib.getExe simulatedSshAskpass}
      export SSH_ASKPASS_REQUIRE=force
      unset CRYPTID_SCHEMA

      prompted() {
        expect ${../../hardware-double/reader/schema-prompted.exp} \
          ${../../tests/schema/prompt-answers.tcl} \
          "$CRYPTID_HOME/prompt-state.tcl" \
          "$CRYPTID_RUN" "$@"
      }

      install -d -m 700 "$CRYPTID_HOME"
      ln -s ${vmSchema} "$CRYPTID_HOME/schema"

      echo "== vault init & open (real LUKS)"
      "$CRYPTID_RUN" vault init
      "$CRYPTID_RUN" vault open
      mountpoint -q -- "$CRYPTID_HOME/private"
      test "$(stat -c %a "$CRYPTID_HOME/private")" = 700
      mapper=$(findmnt --noheadings --output SOURCE --mountpoint "$CRYPTID_HOME/private")
      [[ $mapper == /dev/mapper/* ]] || {
        echo "expected /dev/mapper/* mount source, got: $mapper" >&2
        exit 1
      }

      echo "== seed synthetic legacy PGP primary using real mountpoint"
      ${seed}

      echo "== vault adopt & close/reopen persistence check"
      "$CRYPTID_RUN" vault adopt --yes
      "$CRYPTID_RUN" vault close
      test ! -e "$CRYPTID_HOME/private"
      test ! -e "$mapper"

      "$CRYPTID_RUN" vault open
      mountpoint -q -- "$CRYPTID_HOME/private"
      mapper=$(findmnt --noheadings --output SOURCE --mountpoint "$CRYPTID_HOME/private")
      [[ $mapper == /dev/mapper/* ]] || {
        echo "expected /dev/mapper/* after reopen, got: $mapper" >&2
        exit 1
      }

      nix-instantiate --eval --strict --json \
        --argstr file "$CRYPTID_HOME/schema/default.nix" \
        ${schemaEvaluator}/eval.nix \
        | jq -r '
            . as $schema
            | (
                "credentials", "landings", "groups",
                "materializations", "deviceSecrets", "outputs"
              ) as $kind
            | ($schema[$kind] // {})
            | keys_unsorted[]
          ' > "$HOME/targets"
      mapfile -t names < "$HOME/targets"

      test "''${#names[@]}" -gt 0
      echo "== plan"
      "$CRYPTID_RUN" plan "''${names[@]}"

      echo "== apply"
      prompted apply --yes "''${names[@]}"

      echo "== proof (open vault)"
      prompted -v proof | tee "$HOME/proof.log"
      awk -f ${../migration-proof.awk} "$HOME/proof.log"

      echo "== verify (open vault)"
      "$CRYPTID_RUN" -v verify

      echo "== check synthetic migration invariants"
      ${check}

      echo "== verify PIV slot 9c X.509 certificate on card"
      ykman --device 12345678 piv certificates export 9c - | openssl x509 -noout -subject -nameopt RFC2253 | grep -qF "CN=Alaestor/ssh-agent-ca"

      echo "== verify RECOVERY.md completeness"
      runbook="$CRYPTID_HOME/RECOVERY.md"
      for heading in "# Recovery" "## The container" "## What is inside" "## Put the container away"; do
        grep -qxF "$heading" "$runbook"
      done
      for name in "''${names[@]}"; do
        grep -qF "$name" "$runbook"
      done

      echo "== vault close & closed-vault verify"
      "$CRYPTID_RUN" vault close
      test ! -e "$CRYPTID_HOME/private"
      test ! -e "$mapper"
      "$CRYPTID_RUN" -v verify

      echo "== proof from closed vault (auto-unlock) & final close"
      prompted -v proof | tee "$HOME/proof.log"
      awk -f ${../migration-proof.awk} "$HOME/proof.log"
      mountpoint -q -- "$CRYPTID_HOME/private"
      mapper=$(findmnt --noheadings --output SOURCE --mountpoint "$CRYPTID_HOME/private")
      "$CRYPTID_RUN" vault close
      test ! -e "$CRYPTID_HOME/private"
      test ! -e "$mapper"
      echo "== virtualized LUKS + hardware-double PQ migration passed"
    '';
  };
in
{
  name = "cryptid-migration-vm";

  nodes.machine = {
    security.sudo.enable = false;
    environment.systemPackages = [
      cryptidWithTools
      hardwareDoubleReader
      pkgs.pcsclite
      pkgs.cryptsetup
      pkgs.util-linux
    ];
    environment.variables.PCSCLITE_CSOCK_NAME = "/run/pcscd/pcscd.comm";
    boot.kernelModules = [
      "dm_crypt"
      "loop"
    ];
    systemd.services.pcscd-double = {
      description = "PC/SC smart card daemon with virtual vpcd reader";
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        RuntimeDirectory = "pcscd";
        Environment = [
          "PCSCLITE_HP_DROPDIR=${emptyDropDir}"
          "PCSCLITE_CSOCK_NAME=/run/pcscd/pcscd.comm"
        ];
        ExecStart = "${lib.getExe' pkgs.pcsclite "pcscd"} -f -i --disable-polkit -c ${readerConfDir}";
      };
    };
    virtualisation.memorySize = 2048;
    virtualisation.diskSize = 2048;
  };

  testScript = ''
    machine.start()
    machine.wait_for_unit("pcscd-double.service")
    machine.wait_for_file("/run/pcscd/pcscd.comm")
    machine.succeed("${lib.getExe hardwareDoubleReader} -- ${lib.getExe ceremonyScript}")
  '';
}
