# The entire coupling point between cryptid and the hardware double
# (hardware-double/). It lives in its own top-level directory, outside
# modules/, precisely so that extracting it later is a folder deletion and
# the removal of this one file's import line -- not a rewrite. See
# plan/07-hardware-simulation/04-the-isolation-harness.md.
{
  config.perSystem =
    {
      pkgs,
      lib,
      config,
      ...
    }:
    {
      # `checks.conformance` (modules/core/checks.nix) never registers `simulated`, so a
      # landing fixture's hardware verbs report `skipped` there -- true, but not the whole
      # answer plan/09-hardware-credentials/08 wants proven. This is that other half: the
      # same fixtures, run for real, inside the double's own isolation namespace, with
      # `CRYPTID_CONFORMANCE_TIERS=simulated` registering the tier `conformance.py`
      # otherwise never reaches for on its own.
      #
      # An app, not a `checks.*` attribute, and deliberately not gating `nix flake check`
      # -- the same call `hardware-double-reader-self-test` already made (needs privileged
      # user namespaces a build sandbox may not grant; exit 77 records that as a skip, not
      # a pass or a failure). `ssh-landing.json` is not run here: this plugin registers no
      # simulated-tier double at all (ADR-0052), so its own `checks.conformance` run
      # already reports everything past `vault-unlocked` `skipped`, honestly, with nothing
      # this would add.
      packages.conformance-simulated = pkgs.writeShellApplication {
        name = "conformance-simulated";
        text = ''
          if [ "$#" -eq 0 ]; then
            printf '%s\n' 'usage: conformance-simulated FIXTURE.json [FIXTURE.json...]' >&2
            exit 2
          fi
          export CRYPTID_CONFORMANCE_TIERS=simulated
          status=0
          for fixture in "$@"; do
            "$HARNESS_RUN" -- "$READER_RUN" -- "$CRYPTID_RUN" conformance "$fixture" || status=1
          done
          exit "$status"
        '';
      };

      packages.conformance-simulated-wrapped =
        pkgs.runCommandLocal "conformance-simulated-wrapped"
          {
            nativeBuildInputs = [ pkgs.makeWrapper ];
          }
          ''
            makeWrapper ${lib.getExe config.packages.conformance-simulated} \
              "$out/bin/conformance-simulated" \
              --set HARNESS_RUN \
                ${lib.getExe' config.packages.hardware-double-harness "hardware-double-harness"} \
              --set READER_RUN \
                ${lib.getExe' config.packages.hardware-double-reader "hardware-double-reader"} \
              --set CRYPTID_RUN ${lib.getExe config.packages.cryptid}
          '';

      apps.conformance-simulated = {
        type = "app";
        program = "${config.packages.conformance-simulated-wrapped}/bin/conformance-simulated";
        meta.description = ''
          Run one or more conformance fixtures with the `simulated` tier registered,
          inside the hardware double's isolation namespace -- e.g.
          `nix run .#conformance-simulated -- tests/conformance/pgp-landing.json
          tests/conformance/age-landing.json`. Opt-in and non-gating, like
          `hardware-double-reader-self-test`; its absence from `checks.conformance` is
          deliberate, not an oversight.
        '';
      };

      # A schema, run for real rather than merely evaluated -- `nix-instantiate --eval`
      # proves the schema is well-typed Nix, never that `apply` can actually resolve and
      # dispatch every name it declares against a plugin. This composes the same double
      # `conformance-simulated` does, `apply` in place of `conformance`, across every
      # declared name rather than one fixture at a time.
      #
      # The point is exercising the real double end to end, not merely the non-mutating
      # half of it -- so this dispatches `apply`, not `plan` (`apply` runs `plan` first
      # anyway, ADR-0028's own "`apply` never runs without the `plan` that precedes it").
      # `private/` and `public/` are precreated directly, never through a real backend's
      # `init`/`open`/`close` ceremony -- see the comment beside where that happens below
      # for why and how. `apply` and everything genuinely operator-facing stay
      # [[plan/14-v0-1-0-acceptance/02-live-fire-on-real-hardware]]'s own, deliberately
      # manual and on real hardware -- this is the safe half-step below it, not a
      # replacement for it.
      #
      # The app home is a fresh `mktemp -d`, torn down on exit: SCHEMA.nix is copied in as
      # its `schema/default.nix` rather than pointed at in place, so nothing this runs can
      # ever resolve `--home`/`$CRYPTID_HOME` back to the operator's real one.
      packages.schema-simulated = pkgs.writeShellApplication {
        name = "schema-simulated";
        runtimeInputs = [
          pkgs.nix
          pkgs.jq
          pkgs.python3
          # `devices-provisioned.nix` and `protocol-v0.1.0.nix` both declare a real PIN
          # producer (`command = [ "diceware" "-n" "5" ]`), not cryptid's business to
          # stub (ADR-0003: cryptid invents no vocabulary for a producer's own policy) --
          # this is the operator's own tool, put on `PATH` here the way an operator's
          # shell would, so `apply` actually exercises running it rather than refusing on
          # a missing binary that has nothing to do with what this proves.
          pkgs.diceware
          # `protocol-v0.1.0.nix`'s PIV `management-key` producer -- its own constraint
          # (`PIN_CONSTRAINTS`, plugin_yubikey/constants.py) is 24 bytes hex-encoded, a
          # shape a passphrase-word producer like `diceware` cannot satisfy, so the
          # fixture's own `command` is `openssl rand -hex 24` -- same reasoning as
          # `diceware` above, an operator's own tool rather than one cryptid stubs.
          pkgs.openssl
        ];
        text = ''
              if [ "$#" -ne 1 ]; then
                printf '%s\n' 'usage: schema-simulated SCHEMA.nix' >&2
                exit 2
              fi
              schema=$1
              if [ ! -f "$schema" ]; then
                printf 'schema-simulated: %s: not found\n' "$schema" >&2
                exit 2
              fi

              workdir=$(mktemp -d)
              trap 'rm -rf "$workdir"' EXIT
              export CRYPTID_HOME="$workdir/home"
              mkdir -p "$CRYPTID_HOME/schema" "$CRYPTID_HOME/public" "$CRYPTID_HOME/private"
              cp "$schema" "$CRYPTID_HOME/schema/original.nix"

              # `private/` above is `mkdir`'d, never `cryptid vault init`/`open`'d: an
              # already-open vault is what a fresh directory *is* for `vault.AgeTarball`
              # (`status` reads `home.vault_is_open`, i.e. exactly "does `private/` exist" --
              # src/cryptid/home.py, src/cryptid/age.py), so no passphrase, no container, no
              # ceremony. `vault.Luks` (every fixture's own declared provider) does not take
              # `private/`'s word for it -- `status` also checks a real `/dev/mapper` device-
              # mapper node (src/cryptid/luks.py), which nothing here ever creates and which
              # this deliberately does not chase: standing one up for real is exactly the
              # ceremony that is superfluous to what this proves (plugin dispatch and hardware
              # landing correctness, not which vault backend a fixture happens to declare). So
              # `default.nix` is a thin override of the copy above, `vault.provider =
              # "age-tarball"` regardless of what SCHEMA.nix itself says -- SCHEMA.nix is
              # untouched on disk.
          printf '%s\n' \
            'let' \
            '  original = import ./original.nix;' \
            'in' \
            'original // { vault = original.vault // { provider = "age-tarball"; }; }' \
            > "$CRYPTID_HOME/schema/default.nix"

              # The same six kinds `Manifest.declared()` (src/cryptid/manifest.py) walks, but
              # not in `KINDS`' own order: that order is namespace-collision precedence, not a
              # dependency order to dispatch a single batch `apply` in, and this batches every
              # name a schema declares into exactly one `apply` invocation, in argv order. So
              # this reorders `deviceSecrets` ahead of `materializations` -- a device secret
              # has to be provisioned before its own materialization can read it back out --
              # the same "mint before you use it" reasoning `credentials` ahead of `landings`
              # already reflects, which happens to match `KINDS`. `deviceSecrets` also has to
              # come ahead of `landings`, not merely `materializations`: a landing's PIN
              # requirement resolves through `session.py`'s `stored()` first (the applet's
              # rotated value, once one exists) and only falls back to running the schema's own
              # producer when no device-secret artifact has been minted yet -- a landing
              # dispatched before its device's own `deviceSecrets` name authenticates with a
              # freshly-run producer's value the token was never actually given, not the
              # factory default still in force. Found the hard way: `PasswordNotChecked` on
              # `oct admin import`'s Admin PIN, with no `provisioned yubikey-primary.openpgp`
              # line anywhere earlier in the same run's own log.
              # `credentials` itself is not a flat namespace to walk in whatever order `jq`'s
              # (alphabetical, always -- not declaration order) `keys` happens to hand back:
              # a subkey names its own primary via `certifiedBy` (a plain credential-name
              # string, or absent for a primary), and the primary has to be minted first --
              # `alice/builder-sign` sorting before `alice/primary` is exactly the case that
              # broke alphabetical order in practice. So `credentials` gets its own topological
              # pass (Kahn's algorithm, not assumed depth-1) below; the other five kinds keep
              # `jq`'s order, unchanged.
              #
              # A hardware-exposure credential with a landing is dropped from `credentials`
              # entirely, never given its own `apply`: its own `apply` is already a no-op
              # (`plugin_ssh`/`plugin_age`'s `check_scope` defers all real minting to the
              # landing -- see the `fix(ssh,age): defer hardware-exposure lone credentials to
              # the landing` commit), but `cli.run_apply` cascades *every* named target to the
              # groups it feeds (`cascade.downstream`, ADR-0045) and plans that whole cascade
              # against on-disk state as it stands *before* this call mutates anything -- so
              # naming the bare credential here, ahead of the landing that actually mints it,
              # cascades straight into a group member's own "no public key yet" refusal, purely
              # because that one no-op call happened to also be a group member's name. Verified
              # empirically: `apply alice/card-login` alone (nothing else run yet) reproduces
              # `cryptid-plugin-ssh: group member 'alice/card-login' has no public key yet`.
              # Skipping the no-op call changes nothing about what gets minted -- the landing
              # still runs, still named in `landings` below -- it only avoids a cascade check
              # that this call was never going to need in the first place. A hardware-exposure
              # credential with *no* landing (e.g. `hardware-with-no-landing.nix`) is left in
              # place so its own refusal, if any, still surfaces normally.
              # shellcheck disable=SC2016
              names=$(
                nix-instantiate --eval --strict --json \
                  --argstr file "$CRYPTID_HOME/schema/default.nix" \
                  "$CRYPTID_SCHEMA_EVALUATOR" \
                  | python3 -c '
                      import json, sys

                      schema = json.load(sys.stdin)

                      def topo_sorted_credentials(credentials, landed):
                          remaining = {
                              name: entry
                              for name, entry in credentials.items()
                              if not (entry.get("exposure") == "hardware" and name in landed)
                          }
                          emitted = []
                          seen = set()
                          while remaining:
                              progressed = False
                              for name, entry in list(remaining.items()):
                                  needs = (entry.get("config") or {}).get("certifiedBy")
                                  if needs is None or needs in seen:
                                      emitted.append(name)
                                      seen.add(name)
                                      del remaining[name]
                                      progressed = True
                              if not progressed:
                                  # A real cycle, or a `certifiedBy` naming something outside
                                  # `credentials` entirely -- either way, not something this loop
                                  # is meant to resolve; emit whatever is left in place so the
                                  # eventual `apply` refusal names the actual problem.
                                  emitted.extend(remaining.keys())
                                  break
                          return emitted

                      landings = schema.get("landings") or {}
                      # Flattened `credential/device` (manifest.py, "landings is likewise
                      # evaluator-flattened"), so the credential a landing name mints is
                      # everything before its own last `/`.
                      landed = {name.rsplit("/", 1)[0] for name in landings}

                      names = []
                      names.extend(
                          topo_sorted_credentials(schema.get("credentials") or {}, landed)
                      )
                      for kind in ("deviceSecrets", "landings", "groups", "materializations", "outputs"):
                          names.extend((schema.get(kind) or {}).keys())
                      print("\n".join(names))
                    '
              )

              if [ -z "$names" ]; then
                printf 'schema-simulated: %s declares no target -- nothing to apply\n' "$schema" >&2
                exit 0
              fi

              # One name per `apply`, not one `apply` given every name: `apply` plans every
              # named target before it mutates any of them (session.py's own "`plan` first,
              # always"), so a single batched invocation can never see what an earlier name in
              # the same call minted -- `deviceSecrets` before `materializations`,
              # `credentials` before `landings`, is a real dependency, not a cosmetic ordering.
              # Still one `$HARNESS_RUN`/`$READER_RUN` session, so the double's own state
              # persists across the sequence the way a real token would (each is a fresh
              # namespace and a fresh virtual card, torn down on exit -- see harness/run.sh
              # and reader/client.py's own one-`subprocess.run`-per-invocation shape).
              #
              # A `pin: { prompt = true; }` producer (ADR-0054/0059) has no scripted
              # equivalent of `$CRYPTID_VAULT_PASSPHRASE` -- `session.py`'s `prompt` is always
              # `getpass.getpass`, with no CLI override -- so it is fed canned answers on
              # stdin instead. `getpass` itself falls back to reading one line from `stdin`
              # (with a warning) whenever it cannot control a tty's echo, which every prompt
              # hit here never can; feeding it here, not left to crash on a closed stdin with
              # `EOFError`, is what actually exercises the `prompt = true` spelling rather than
              # refusing to reach it at all. Not a secret: this double is simulated and every
              # artifact it produces is torn down on exit. Process substitution, not a pipe --
              # `yes` never exits on its own, and piping it in would make `set -o pipefail`
              # (`writeShellApplication`'s own default) read its SIGPIPE exit as this whole
              # invocation having failed even when every `apply` below it succeeded.
              # The one answer fed is `"123456"`, not an arbitrary placeholder: every
              # `prompt = true` role across every fixture this runs has to accept it, and
              # `plugin_yubikey.constants.PIN_CONSTRAINTS`' own floor (`pin`: 6 to 8 digits,
              # `user`: 6 or more characters) is the tightest any of them declare --
              # 6 digits satisfies both. A non-numeric canned answer (e.g. the app's own
              # name) satisfied `user` alone and only ever surfaced against a PIV fixture
              # once `deviceSecrets` ordering stopped masking it.
              # Each `apply` gets its own `< <(yes ...)` stream, not one shared across the
              # whole loop: Python's buffered stdin reads a full chunk per `readline()`
              # (not line-by-line off a pipe), so one invocation's buffer can swallow several
              # of `yes`'s repeated lines and, worse, cut one off mid-line on process exit --
              # bytes the kernel pipe already handed out and gone for good, not returned for
              # the next invocation to see. A loose constraint (`user`: 6 or more characters)
              # never noticed; `pin`'s exact 6-to-8-digit count did, once `deviceSecrets`
              # ordering stopped masking it -- reproduced empirically, not inferred from the
              # regex alone.
            # The stdin scheme described above could not reach age-plugin-yubikey's
            # `/dev/tty` prompt. Expect now gives each apply a pty and answers both
            # that PIN prompt and cryptid's prompted device secrets.
            # shellcheck disable=SC2086,SC2016
              exec "$HARNESS_RUN" -- "$READER_RUN" -- bash -c '
                set -e
                for name in "$@"; do
                ${lib.getExe pkgs.expect} ${../../hardware-double/reader/schema-apply.exp} \
                  "$CRYPTID_RUN" "$name" "123456"
                done
              ' bash $names
        '';
      };

      packages.schema-simulated-wrapped =
        pkgs.runCommandLocal "schema-simulated-wrapped"
          {
            nativeBuildInputs = [ pkgs.makeWrapper ];
          }
          ''
            makeWrapper ${lib.getExe config.packages.schema-simulated} \
              "$out/bin/schema-simulated" \
              --set HARNESS_RUN \
                ${lib.getExe' config.packages.hardware-double-harness "hardware-double-harness"} \
              --set READER_RUN \
                ${lib.getExe' config.packages.hardware-double-reader "hardware-double-reader"} \
              --set CRYPTID_RUN ${lib.getExe config.packages.cryptid} \
              --set CRYPTID_SCHEMA_EVALUATOR ${config.cryptid.schemaEvaluator}
          '';

      apps.schema-simulated = {
        type = "app";
        program = "${config.packages.schema-simulated-wrapped}/bin/schema-simulated";
        meta.description = ''
          `apply` every name a schema declares, against a fresh throwaway app home with an
          already-open vault, inside the hardware double's isolation namespace -- e.g.
          `nix run .#schema-simulated -- tests/schema/valid/protocol-v0.1.0.nix`.
          Verification one step past `nix-instantiate --eval`: real plugin dispatch, real
          (simulated) hardware presence checks, and material actually generated and landed
          on the double, against a throwaway app home this run tears down on exit. Opt-in
          and non-gating, like `conformance-simulated`.
        '';
      };
    };

  config.nucleus.outputsExpression = ''
    inputs:
      inputs.flake-parts.lib.mkFlake { inherit inputs; } {
        imports = [ ./nucleus/flake-module.nix ./hardware-double/flake-module.nix ]
          ++ import ./nucleus/list-modules.nix ./modules;
      }
  '';
}
