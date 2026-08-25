# Schema

The declaration language. **Schema UX is a first-class concern** — the shape of the
declaration drives the shape of everything downstream, so this doc pushed back on the
other docs rather than merely implementing them. See
[ADR-0012](adr/0012-schema-is-a-nix-module-system-with-a-shared-base.md) and
[ADR-0013](adr/0013-app-home-schema-is-cryptids-sole-operating-source-of-truth.md).

## Surface

**Owns:** concrete syntax, attribute vocabulary, defaults, validation, and the ergonomics
of declaring things.

**Defers:** what the constructs *mean* → [artifact-model.md](artifact-model.md). Policy
about which credentials should be declared → [protocol.md](protocol.md). File-path and
on-disk naming conventions → [state.md](state.md), whose layout the schema derives paths
from rather than restating ([ADR-0023](adr/0023-artifact-paths-are-derived-not-declared.md)).
Whether host-material export/rekeying is a cryptid subfeature →
[plugins.md](plugins.md) (open; not yet settled).

---

## Design driver: the UX test

Every syntax proposal is judged against one question:

> What does it take to add a signing subkey for a new host?

If that is not obviously four or five lines, the syntax is wrong. Second test: *can the
operator read the whole declaration aloud and have it describe their security posture
accurately?* The schema is documentation that happens to execute — arguably its primary
value, since the legacy system's real failure was that the protocol lived in a prose
document that could silently drift from the scripts.

## Concrete language: Nix

The schema is Nix attribute sets, not TOML, YAML, or a bespoke DSL. This isn't a
decorative choice — the whole point of the [Validation](#validation) section below is
**evaluation-time refusal**: unknown plugin, incompatible group policy, a dangling
reference, a cycle. An inert data format gets none of that for free; it would mean
hand-rolling a validator to reproduce what Nix's evaluator already does. The project is
already Nix-flake-shaped end to end, so this is the obvious choice, not merely an
adequate one.

## Schema-of-schemas: a shared core, plugin-owned extensions

The schema is not one flat, ever-growing attribute set owned entirely by core. Core
defines a small, genuinely type-agnostic **shared base** — fields true of *every*
credential regardless of type. Each plugin then contributes its own `options`/`config`
layered on top of that base, the same shape a NixOS service module uses to layer
type-specific options onto a common `enable`/`package` base. `type` selects which
plugin's module applies to a given credential declaration.

This keeps core honest about what's actually universal. PGP's `identity` block (a
primary key certifying its subkeys) and PGP's native `expiry` field are **PGP-plugin
concepts**, not core ones — age and SSH credentials have neither. Promoting them to core
would either force every other plugin to carry meaningless fields, or force core to grow
a special case per plugin as new ones ship. See [ADR-0012](adr/0012-schema-is-a-nix-module-system-with-a-shared-base.md).

### Hard relations vs. soft relations

Two, deliberately different, kinds of relationship exist between credentials:

- **Hard relation**: a relationship a plugin itself defines and enforces structurally.
  PGP's primary-certifies-subkey relationship is the concrete instance in this codebase;
  a plugin without a structural mechanism (SSH, age) simply has none. Hard relations are
  scoped entirely to the plugin that defines them — core never invents one on a plugin's
  behalf.
- **Soft relation**: a relationship expressed only by naming convention (`alice/`,
  `pc/`), carrying zero enforced meaning. Purely for the operator's own legibility; an
  external tool may key off these names, but cryptid attaches no semantics to them.

The age break-glass/resident algorithm-compatibility bug (see
[protocol.md#known-gaps](protocol.md#known-gaps)) is the concrete test of this split: it
is handled as a **soft** relation, checked *behaviorally* by `proof` and a group's
`policy.mutually-encryptable` — a tested output — rather than promoted to a schema-level
hard link between the two credentials. No structural relationship was needed to catch it,
only a working round-trip check.

## Sketch

Illustrative only — exact plugin-module wiring is implementation, not committed syntax
here.

```nix
{
  schemaVersion = 1;

  vault.provider = "age-tarball";

  devices.yubikey-primary.meta.description = "Daily-driver token.";

  identity.alice = {
    # PGP-plugin-owned concept: identity has no meaning outside pgp's own module.
    userids = [ "Alice Adams <alice@example.org>" ];
    primary = "alice/primary";    # a reference; every credential is declared once
  };

  credentials = {
    "alice/primary" = {
      type = "pgp";
      purpose = "certification";
      exposure = "offline";
      algorithm = "ed25519";
      expiry = "13mo";              # PGP-native field, not core
      rotationCadence = "extend/13mo";
    };

    "alice/card-sign" = {
      type = "pgp";
      purpose = "signing";
      exposure = "hardware";
      device = "yubikey-primary";
      algorithm = "ed25519";
      expiry = "13mo";
      rotationCadence = "13mo";
      meta.description = "Card-resident PGP signing subkey, daily-driver.";
    };

    "alice/builder-sign" = {
      type = "pgp";
      purpose = "signing";
      exposure = "host-resident";
      host = "builder";
      algorithm = "ed25519";
      expiry = "3mo";
      rotationCadence = "3mo";
      meta.description = "Autonomous signing subkey for the builder host.";
    };

    "alice/laptop-age" = {
      type = "age";
      purpose = "encryption";
      exposure = "hardware";
      device = "yubikey-primary";
      algorithm = "x25519";
      recovery = "alice/laptop-age-bg";   # explicit link, not implicit creation
      rotationCadence = "1y";
    };

    "alice/laptop-age-bg" = {
      type = "age";
      purpose = "encryption";
      exposure = "offline";
      algorithm = "x25519";         # agreeing with its pair is the point; see below
      rotationCadence = "1y";
      meta.description = "Break-glass pair for alice/laptop-age.";
    };
  };

  groups = {
    "signs-on-my-behalf" = {
      members = [ "alice/card-sign" "alice/builder-sign" ];
      output = "signers.asc";       # filename only: public/pgp/ follows from class and type
      class = "public";
    };

    "may-decrypt-my-files" = {
      members = [ "alice/laptop-age" "alice/laptop-age-bg" ];
      output = "recipients.txt";
      class = "public";
      policy.max-exposure = "hardware";     # rejects host-resident members
      policy.mutually-encryptable = true;   # see "Hard relations vs. soft relations" above
    };
  };

  outputs = {
    "paper-primary" = {
      mechanism = "paperkey";
      inputs = [ "alice/primary" ];
      class = "secret";
    };
    "qr-paper-primary" = {
      mechanism = "qrencode";
      inputs = [ "paper-primary" ];   # an output can be another output's input
      class = "secret";
    };
    "revoke-primary" = {
      mechanism = "revocation-cert";
      inputs = [ "alice/primary" ];
      class = "public";               # a policy choice; see threat-model.md
    };
  };
}
```

## Attribute vocabulary

### Shared credential base (core, every plugin)

| Attribute | Notes |
|---|---|
| `type` | Selects the plugin module whose extra options apply. Required. |
| `purpose` | Capability, not mechanism: `signing`, `encryption`, `authentication`, `certification`. |
| `exposure` | `offline` \| `hardware` \| `host-resident`. See [threat-model.md](threat-model.md#exposure-tier). |
| `device` / `host` | Where it lives — two separate attributes, not one polymorphic field, since `exposure` already discriminates the tier. |
| `recovery` | Explicit reference to another credential's name (or absent), never a keyword. Nothing is inferred; see [Nothing is inferred](#nothing-is-inferred) below. |
| `algorithm` | The concrete algorithm or recipient type, in the plugin's own vocabulary. Mandatory, no default. Core compares it for equality and never interprets it; see [Algorithm compatibility](#algorithm-compatibility) and [ADR-0024](adr/0024-algorithm-is-a-mandatory-shared-base-field.md). |
| `class` | `secret` or `public`. Defaults to `public` for `hardware` exposure (the secret half never lands on disk) and `secret` otherwise; overridable. Picks the tree the credential's artifacts live in — see [ADR-0023](adr/0023-artifact-paths-are-derived-not-declared.md). |
| `rotationCadence` | Duration, mandatory, **no default** — carried from [protocol.md](protocol.md#rotation-and-expiry) and [ADR-0005](adr/0005-no-protocol-level-defaults.md). Universal: every credential has a rotation policy even if it has no native cryptographic expiry to set. |
| `meta.description` | Free text. Inspectable documentation in place of ad-hoc comments. |

### Plugin-owned extensions (examples, not exhaustive)

| Plugin | Extra options |
|---|---|
| `pgp` | `identity` (hard relation: primary certifies subkeys), `expiry` (native field) |
| `age` | plugin-specific recipient handling; the recipient type itself is the shared `algorithm` |
| `ssh` | authorized-principal and certificate concepts; the key type is the shared `algorithm` |

### Group

| Attribute | Notes |
|---|---|
| `members` | Credential names. No implicit membership — break-glass credentials join a group only if explicitly listed, per [Nothing is inferred](#nothing-is-inferred). Members share a `type`: one materialization lands in one plugin's box. |
| `output` | Filename of the materialization artifact, not a path. The directory follows from `class` and the members' type ([ADR-0023](adr/0023-artifact-paths-are-derived-not-declared.md)). |
| `class` | `secret` or `public`. Mandatory here — a group has no `exposure` to infer it from. |
| `policy` | Constraints checked at eval and at verify (e.g. `max-exposure`, `mutually-encryptable`). |

### Output / mechanism

Outputs are a **separate top-level block**, not attributes nested on credentials. An
output's input may be a credential, a group, or another output — a QR encoding of a
paperkey backup takes the paperkey output as its input, not a credential — so nesting
under one owning credential would require picking an arbitrary owner where none exists.

| Attribute | Notes |
|---|---|
| `mechanism` | The transformation: `qrencode`, `paperkey`, `merge`, `export-cert`. |
| `inputs` | Artifact references — credentials, groups, or other outputs. Always a list, even of one. |
| `class` | `secret` or `public`. Mandatory. Picks the tree; the box beneath it follows from the artifact being transformed. |

`class` has no default here, unlike a credential's, and the difference is deliberate. A
credential's class is mechanically forced — hardware-resident material cannot land on disk,
so there is nothing to ask. An output's rarely is: a revocation certificate is the standard
example, where `public` keeps it usable when the vault's contents are unreachable and by
someone who is not the operator, and `secret` keeps it away from anyone who would publish
it, and neither answer is derivable from anything cryptid knows. Making it mandatory forces
the judgement to be stated rather than inherited from a default nobody chose. See
[threat-model.md](threat-model.md#confidentiality-class).

Nothing in this block is implicit. A revocation certificate, a paperkey backup, an exported
certificate — none exist unless declared, and cryptid never produces one because it seemed
advisable, nor warns that one is absent. That is
[principles.md](principles.md)'s "rules may resolve, not decide" applied to the artifact
graph.

## Algorithm compatibility

Credentials must record their **concrete algorithm / recipient type**, not merely their
purpose. This is not bookkeeping — it is load-bearing, and there is a live example. The
field is `algorithm`, mandatory on every credential, written in the plugin's own
vocabulary; core compares it for equality and never interprets it, per
[ADR-0024](adr/0024-algorithm-is-a-mandatory-shared-base-field.md).

The current age break-glass key was generated as post-quantum, while `age-plugin-yubikey`
supports only conventional recipients. The two therefore **cannot be encrypted to
together** — meaning the break-glass key, in practice, does not currently function as one.
See [protocol.md](protocol.md#known-gaps).

That failure is exactly what a group policy should catch:

```
policy.mutually-encryptable = true
```

*"Every member of this group must be usable as a recipient in a single operation alongside
every other member."* Violations are caught at evaluation time, before anything is
encrypted to a set that cannot actually be decrypted by all of it. This — plus `proof`'s
functional round-trip — is why this stays a **soft** relation rather than a schema-level
hard link between the paired credentials: see
[Hard relations vs. soft relations](#hard-relations-vs-soft-relations).

## Validation

Nix's real value here is **not codegen** — it is evaluation-time validation and closure
pinning. The schema should refuse to evaluate when:

- a credential names an unsupported purpose for its plugin (an unknown *plugin* needs no
  check — `type`'s enum is derived from the plugins the build was composed with, so an
  undeclared one is unrepresentable; see
  [ADR-0022](adr/0022-composed-plugin-set-derives-the-type-enum.md))
- a group policy is violated by a declared member
- a group mixes credential types, since its one materialization has only one plugin box
  to land in (see [ADR-0023](adr/0023-artifact-paths-are-derived-not-declared.md))
- a mechanism's input doesn't exist, or the dependency graph has a cycle
- a credential requiring hardware names a device that isn't declared
- a group requires mutual encryptability and its members' algorithms are incompatible
- a credential omits `rotationCadence`, `algorithm`, or the schema omits `schemaVersion`
- a reference dangles: a `recovery`, a group member, or an `identity`'s `primary`
- an identity's `primary` is not a certification-purpose PGP credential
- a declaration carries an attribute no module declares, which is the module system's
  own default and is accepted deliberately (the parked `extension.<name>` escape hatch in
  [unplanned-feature-ideas.md](unplanned-feature-ideas.md) is refused, not merely unbuilt)

Placement is absent from that list on purpose. A `secret`-class artifact cannot be
written into the public subtree, because no one writes a path at all — see
[ADR-0023](adr/0023-artifact-paths-are-derived-not-declared.md). Checking the tree on
disk is `verify`'s job.

Catching these at eval — before touching hardware — is most of the point. Every entry
here has a fixture under `tests/schema/refused/` that must fail to evaluate; a validator
with no failing test proves nothing.

## Nothing is inferred

An earlier draft leaned toward `recovery = "breakglass"` implicitly creating a second
credential, and toward break-glass credentials joining a group implicitly. Both are
rejected. [principles.md](principles.md) forbids exactly this: convenient magic is
precisely what the legibility invariant rules out, and a credential (or group member)
that exists without being visibly declared is unreadable state.

**Declare every credential explicitly and link them where a relationship exists.** The
co-output relationship in [artifact-model.md](artifact-model.md) still governs
*creation* (one hardware-touch session can still mint a resident credential and its
break-glass pair together); it just doesn't get to conjure declarations or group
membership. More verbose, and correct.

## Schema versioning

The schema carries a mandatory `schemaVersion` field, with no default — same posture as
`rotationCadence`, per [ADR-0005](adr/0005-no-protocol-level-defaults.md). Automated
migration is deliberately **not** designed yet: there's no v1→v2 diff to learn from
before the schema has even shipped v1, and deciding a migration story before seeing a
real one would be guessing. Revisit once a second schema version actually exists.

## Where the schema lives

Cryptid reads its schema from the **app home directory**, alongside the vault and the
rest of its state — never from a flake, a dotfiles repo, or any other external location.
An operator may maintain their own outer source of truth (a declarative file vendored
into a personal flake, itself producing the file that ends up in the app home directory)
but that is entirely outside cryptid's scope. See
[ADR-0013](adr/0013-app-home-schema-is-cryptids-sole-operating-source-of-truth.md).

## Open questions

- **OPEN, deferred to [plugins.md](plugins.md):** should host-material export/rekeying
  (e.g. re-encrypting private material for delivery to a specific host, or an
  agenix-style rekey) be a cryptid subfeature, or an external tool that consumes the
  schema's soft-relation names? No shape yet — deliberately left open rather than forced.

  The file-path half of this question is settled:
  [ADR-0023](adr/0023-artifact-paths-are-derived-not-declared.md) gives the top two
  levels to state.md's layout and derives them, leaving each plugin the filenames inside
  its own box. Vault-internal naming is still the vault backend's business.

- **OPEN:** `purpose` is a single enum value per credential —
  `certification | signing | encryption | authentication` — one declaration, one
  capability. Real OpenPGP subkeys can carry more than one key flag at once (e.g. a
  subkey that both signs and authenticates), and nothing here or in the `pgp` plugin
  addresses that yet; `plugin_pgp.py` is explicitly scoped to the single-purpose
  certification primary so far, not a rejection of the multi-capability case, just not
  reached. If a plugin needs to express it, the shape floated in discussion was a
  `capability.{certify,sign,encrypt,authenticate}` set of booleans replacing the scalar
  `purpose` for plugins that need it — but this raises its own question before it can be
  built: `algorithm`, `exposure`, and the identity/`recovery` reference machinery all
  assume a credential has exactly one `purpose` to check against (e.g. an identity's
  `primary` must be `purpose == "certification"`), so multi-capability isn't just an
  additional field, it touches every place `purpose` is currently compared as a scalar.
  No shape committed; recording the gap so it isn't rediscovered from scratch.
