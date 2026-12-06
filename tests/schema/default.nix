# The fixture corpus. A validator with no failing test proves nothing, so every refusal
# schema.md lists has a schema here that must not evaluate.
{
  lib,
  plugins,
  backends,
}:
let
  # Composed alongside the real plugins so the corpus can exercise refusals that need a
  # second plugin, and so `type`'s enum visibly follows the composition it was built with.
  # Shared with `checks.schema-diagnostics` (modules/core/checks.nix), which runs the
  # same fixtures through a separate nix-instantiate process to recover the diagnostic
  # text `builtins.tryEval` below discards.
  evalSchema = import ../../modules/lib/_schema/eval.nix {
    inherit lib backends;
    plugins = import ./test-plugins.nix { inherit lib plugins; };
  };

  fixtures =
    directory:
    lib.mapAttrsToList (name: _: {
      inherit name;
      evaluated = builtins.tryEval (
        builtins.deepSeq (evalSchema {
          file = directory + "/${name}";
        }) true
      );
    }) (builtins.readDir directory);

  accepted = fixtures ./valid;
  refused = fixtures ./refused;

  wronglyRefused = map (fixture: "valid/${fixture.name} was refused") (
    lib.filter (fixture: !fixture.evaluated.success) accepted
  );

  wronglyAccepted = map (fixture: "refused/${fixture.name} evaluated") (
    lib.filter (fixture: fixture.evaluated.success) refused
  );

  generated = evalSchema {
    file = ./valid/landing-age.nix;
  };
  copied = evalSchema {
    file = ./valid/landings.nix;
  };
  pivImported = evalSchema {
    file = ./valid/landing-ssh-piv.nix;
  };
  full = evalSchema {
    file = ./valid/full.nix;
  };
  outputs = full.outputs;

  outputFailures =
    lib.optional (!outputs.sealed-revocation.derived) "age-encrypt is not marked derived"
    ++ lib.optional outputs.revoked-primary.derived "OpenPGP revocation is marked derived"
    ++ lib.optional (
      pivImported.landings."alice/piv-sign/token".artifacts ? secret
    ) "SSH copy-to-piv landing must not emit a phantom secret artifact"
    ++ lib.optional (
      (full.groups.signers.directory or null) != "public/pgp" || full.groups.signers ? path
    ) "groups must emit directory matching outputs instead of misleading path";

  serialFailures = lib.optional (
    [
      generated.devices.yubikey-primary.serial
      generated.deviceSecrets."yubikey-primary.piv".serial
      generated.materializations.yubikey-primary.serial
      generated.landings."alice/card-encrypt/yubikey-primary".serial
    ] != lib.replicate 4 "12345678"
  ) "device, provision, materialization and landing disagree on the canonical serial";

  originFailures =
    let
      pgpGenerated = evalSchema {
        file = ./valid/pgp-on-card-keyset.nix;
      };
    in
    lib.optional (
      pgpGenerated.landings."alice/card-encrypt/yubikey-primary".inputs != [ "alice/primary.public" ]
    ) "generated PGP subkey does not depend on its keyset producer"
    ++ lib.optional (
      generated.landings."alice/card-encrypt/yubikey-primary".artifacts.public.payload != "recipient.txt"
    ) "age landing public artifact has no recipient payload"
    ++ lib.optional (
      pivImported.artifacts."alice/piv-sign.private".payload != "key"
    ) "SSH private artifact has no key payload"
    ++ lib.optional (
      generated.artifacts ? "alice/card-encrypt.private"
    ) "generated credential declares a vault private artifact"
    ++ lib.optional (
      !(generated.artifacts ? "alice/card-encrypt.public")
    ) "generated credential lacks a public artifact"
    ++ lib.optional (
      !(copied.artifacts ? "alice/card-sign.private")
    ) "copied credential lacks a vault private artifact"
    ++ lib.optional (
      !(pivImported.artifacts ? "alice/piv-sign.private")
    ) "PIV-imported credential lacks a vault private artifact";

  failures = wronglyRefused ++ wronglyAccepted ++ originFailures ++ outputFailures ++ serialFailures;
in
if failures == [ ] then
  "${toString (lib.length accepted)} accepted, ${toString (lib.length refused)} refused"
else
  throw (
    "schema fixtures disagree:\n" + lib.concatMapStringsSep "\n" (failure: "  - ${failure}") failures
  )
