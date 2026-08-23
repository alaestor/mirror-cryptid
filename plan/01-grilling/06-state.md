---
tags:
  - type/plan/task
  - scope/design
status: done
spec: []
blocked-by:
  - "[[plan/01-grilling/05-schema]]"
---

`docs/brainstorming/state.md` — 2 **OPEN**. On-disk layout, the vault, record
keeping. `principles.md` already overrides one call here: a journal must never
become authoritative, since a journal is a format that requires interpretation.

Carries a decision from [[plan/01-grilling/02-threat-model]]: vault backend (LUKS
container vs. age-encrypted tarball, etc.) is pluggable, not fixed. Design the vault
backend interface here; wire it into the plugin contract in
[[plan/01-grilling/07-plugins]].

Carries a decision from [[plan/01-grilling/04-artifact-model]]: rotation is
non-destructive by design — cryptid never destroys its own bookkeeping about a
generation when it has a choice (retired generations are retained, not deleted). The
physical retention/pruning mechanism is undecided; the legacy datetime-prefix scheme
(which doubled as rollback/pruning) is a candidate, as is something closer to
content-addressed/versioned storage — pick based on what this task actually needs, not
by carrying the legacy mechanism forward by default.

# Tasks
- [x] Grill to resolve the OPENs and pressure-test scenarios
- [x] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
- [x] Update `CONTEXT.md` with any resolved vocabulary
- [x] Write `docs/state.md`

> [!NOTE]
> Both drafted OPENs resolved: the age vault backend doesn't meaningfully weaken
> anything (once open, a vault is just a folder path regardless of backend — see
> [ADR-0014](../../docs/adr/0014-vault-backend-is-a-pluggable-interface.md)); GC is
> never automatic on `secret` material, full stop.
>
> The session went further than the draft anticipated. Legacy `certs/`/`revocations/`
> subfolder naming was rejected in favor of layout derived purely from class (public/
> private) and type (plugin) — the same rule that then forced a real reversal: merged/
> derived artifacts (`recipients.txt`, `authorized_keys`) turned out to need the same
> generation-versioning treatment as any credential, not the "just overwrite it"
> treatment first assumed. That reversal came from working out why the app home
> directory *isn't* modeled as literal Nix derivations despite being conceptually
> store-like — see [ADR-0015](../../docs/adr/0015-app-home-directory-is-a-private-artifact-store-not-the-nix-store.md).
> Export turned out to be a fully separate, opt-in, per-artifact concern (not
> versioned, not cryptid's to bundle), with its concrete schema shape (a candidate
> `extension.<name>` escape-hatch namespace) deliberately deferred to `07-plugins`
> rather than retrofitted into the already-crystallized `schema.md`. Generation's
> `@N` counter survived a real challenge to its necessity (datetime alone looked
> sufficient at first) once the stable-reference and clock-skew arguments surfaced.
> Record keeping confirmed Option A (directory-is-the-record); journal, prune,
> attestation-hashing, and a git-backed-history idea all got parked in the new
> [unplanned-feature-ideas.md](../../docs/unplanned-feature-ideas.md) rather than
> designed.
>
> Forward notes planted for [[plan/01-grilling/07-plugins]]: `vault.provider`'s
> concrete shape (string/enum vs. a Nix package); the `extension.<name>` schema
> escape-hatch for export and other consumer-owned data; whether host-material
> export/rekeying is a cryptid plugin or an external tool (still carried from
> `05-schema`, still genuinely open).
