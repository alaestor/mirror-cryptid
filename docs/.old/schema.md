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
How host material is sealed for delivery → [plugins.md](plugins.md); it is the
`age-encrypt` mechanism ([ADR-0071](adr/0071-host-material-sealing-is-a-mechanism-the-age-plugin-publishes.md)).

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
credential regardless of type, and they sit flat on the credential. Each plugin then
contributes its own options under that credential's **`config`** block, the same shape a
NixOS service module uses to layer type-specific options onto a common `enable`/`package`
base. `type` selects which plugin's module applies, and a credential is exactly one
plugin's, which is why the block is keyed by the fixed word `config` rather than by the
plugin's name (ADR-0037).

Which bucket a field belongs to is decided by **who consumes it**, never by whose
vocabulary its value is drawn from. PGP's native `expiry`, its `userids`, and even
`algorithm` are read only by the plugin that understands them, so all three live in
`config`; `algorithm`'s value being plugin vocabulary is not what puts it there, core's
inability to interpret it is (ADR-0038). Promoting them to core would either force every
other plugin to carry meaningless fields, or force core to grow a special case per plugin
as new ones ship. See [ADR-0012](adr/0012-schema-is-a-nix-module-system-with-a-shared-base.md).

A plugin's schema module declares four things, and nothing else: the `purposes` it can
implement, the `credential` options it contributes under `config`, any assertions it
contributes at `schema` level, and the `references` — attribute paths into its own `config`
— naming which of its options point at another declared artifact. That last one is the
whole of what core learns about a plugin's relations. Core resolves those references,
refuses a dangling one, and refuses a cycle; what the relation *means* stays the plugin's,
and core never learns the word "subkey"
([ADR-0040](adr/0040-credential-references-are-typed-edges-a-plugin-declares.md)).

### Hard relations vs. soft relations

Two, deliberately different, kinds of relationship exist between credentials:

- **Hard relation**: a relationship a plugin itself defines and enforces structurally.
  PGP's primary-certifies-subkey relationship is the concrete instance in this codebase;
  a plugin without a structural mechanism (SSH, age) simply has none. Hard relations are
  scoped entirely to the plugin that defines them — core never invents one on a plugin's
  behalf. A plugin *states* one by declaring which of its `config` options are credential
  references, which core resolves and refuses cycles in without ever learning what the
  relation means (ADR-0040).
- **Soft relation**: a relationship expressed only by naming convention (`alice/`,
  `pc/`), carrying zero enforced meaning. Purely for the operator's own legibility; an
  external tool may key off these names, but cryptid attaches no semantics to them.

The age break-glass/resident algorithm-compatibility bug (see
[protocol.md#known-gaps](protocol.md#known-gaps)) is the concrete test of this split: it
is handled as a **soft** relation, checked *behaviorally* by `proof` and a group selecting
`age`'s `mutually-encryptable` recipe ([ADR-0048](adr/0048-a-plugin-publishes-recipes-and-a-recipe-owns-its-proof.md))
— a tested output — rather than promoted to a schema-level hard link between the two
credentials. No structural relationship was needed to catch it, only a working round-trip
check.

## Sketch

Illustrative only — exact plugin-module wiring is implementation, not committed syntax
here.

```nix
{
  schemaVersion = 1;

  vault.provider = "age-tarball";

  devices.yubikey-primary = {
    meta.description = "Daily-driver token.";
    serial = "12345678";
    provision.openpgp = {
      # what cryptid sets on this applet; declaring it at all is the instruction
      retries = { user = 5; admin = 3; reset = 3; };
      pins.user  = { prompt = true; };                 # operator types it, daily
      pins.admin = { command = [ "diceware" "-n" "5" ]; };   # minted, nobody types it
    };
    # PIV is absent: cryptid neither provisions nor resets it, and holds none of its PINs.
  };

  identities.alice.meta.description = "Personal identity.";

  credentials = {
    "alice/primary" = {
      type = "pgp";
      identity = "alice";
      purpose = "certification";
      exposure = "offline";
      rotationCadence = "13mo";     # cryptid's policy vocabulary; diagnostic only
      config = {                    # everything the pgp plugin owns
        algorithm = "ed25519";
        userids = [ "Alice Adams <alice@example.org>" ];
        expiry = "13mo";            # PGP-native: enforced by consumers, not by cryptid
      };
    };

    "alice/card-sign" = {
      type = "pgp";
      identity = "alice";
      purpose = "signing";
      exposure = "hardware";        # no device field: see `landings` below
      rotationCadence = "13mo";
      meta.description = "Card-resident PGP signing subkey, daily-driver.";
      config = {
        algorithm = "ed25519";
        expiry = "13mo";
      };
    };

    "alice/builder-sign" = {
      type = "pgp";
      identity = "alice";
      purpose = "signing";
      exposure = "host-resident";
      host = "builder";
      rotationCadence = "3mo";
      meta.description = "Autonomous signing subkey for the builder host.";
      config = {
        algorithm = "ed25519";
        expiry = "3mo";
      };
    };

    "alice/laptop-age" = {
      type = "age";
      identity = "alice";
      purpose = "encryption";
      exposure = "hardware";
      meta.recovery = "alice/laptop-age-bg";   # exposition; nothing checks it
      rotationCadence = "1y";
      config.algorithm = "x25519";
    };

    "alice/laptop-age-bg" = {
      type = "age";
      identity = "alice";
      purpose = "encryption";
      exposure = "offline";
      rotationCadence = "1y";
      meta.description = "Break-glass pair for alice/laptop-age.";
      config.algorithm = "x25519";        # agreeing with its pair is the point; see below
    };
  };

  landings = {
    # one credential's residence on one token; keyed by the pair
    "alice/card-sign"."yubikey-primary" = {
      recipe = "generate-on-card";        # material never existed off the token
      config.touchPolicy = "Cached";      # oct's vocabulary, per slot
      # no slot field: pgp derives SIG from purpose
    };

    "alice/laptop-age"."yubikey-primary" = {
      recipe = "generate-on-card";
      config = {
        slot = "82";                      # a PIV retired slot; a real choice, so written down
        pinPolicy = "once";
        touchPolicy = "always";
      };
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
      recipe = "mutually-encryptable";      # published by age; see "Recipes" below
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
| `host` | Which host holds a `host-resident` credential. A *hardware* credential names no device here: its residence is a [landing](#landing), declared separately, because one credential may live on more than one token and each residence has facts of its own ([ADR-0064](adr/0064-a-landing-is-a-first-class-artifact.md)). |
| `meta.recovery` | Explicit reference to another credential's name (or absent), never a keyword. **Exposition only**: it constrains nothing, is checked by nothing, and no proof depends on it — the compatibility guarantee comes from a group's recipe proof and only from there. It exists so that `recover` can name *which* vault credential to reach for when a token is gone, which a group's membership set cannot say, being undirected. |
| `identity` | Explicit reference to a declared identity, or absent — a device secret belongs to no person. Also the operator's selector: `verify alice` expands to every credential naming Alice ([ADR-0039](adr/0039-identity-is-a-core-entity-and-a-selector.md)). |
| `class` | `secret` or `public`. Defaults to `secret`; overridable. Picks the tree the credential's artifacts live in — see [ADR-0023](adr/0023-artifact-paths-are-derived-not-declared.md). A `hardware` credential is the case this does not summarise: it has artifacts on *both* sides — a public half in plaintext state and a [stub](#landing) in the vault — so each artifact carries the class its producing plugin declares, and there is no `hardware` ⇒ `public` default ([ADR-0067](adr/0067-a-hardware-credentials-stub-is-secret-class.md)). |
| `rotationCadence` | A bare duration, mandatory, **no default** — carried from [protocol.md](protocol.md#rotation-and-expiry) and [ADR-0005](adr/0005-no-protocol-level-defaults.md). `"never"` is legitimate and says something the field's absence does not. Universal: every credential has a rotation policy even if it has no native cryptographic expiry to set. Purely diagnostic ([ADR-0033](adr/0033-rotation-cadence-is-a-flat-cryptid-scope-field.md)). |
| `config` | The owning plugin's own options. Core validates the block's shape through the plugin's module and reads nothing inside it, except the references the plugin declares. |
| `meta.description` | Free text, for exposition only. Inspectable documentation in place of ad-hoc comments; nothing reads it to decide anything. |

### Plugin-owned extensions, under `config` (examples, not exhaustive)

| Plugin | Options under `config` |
|---|---|
| `pgp` | `algorithm`, `expiry` (native field), `userids` on a certification primary, and `certifiedBy` when subkeys land (hard relation: primary certifies subkeys) |
| `age` | `algorithm` as the recipient type, plus plugin-specific recipient handling |
| `ssh` | `algorithm` as the key type, plus authorized-principal and certificate concepts |

### Identity

A person or role credentials belong to, declared once at the top level and named by the
`identity` field on each credential. Core owns it — an identity spans plugins — while
whatever a plugin needs to *mint* under that identity, such as PGP's `userids`, stays in
the credential's `config`. An identity is a **selector, never a target**: it has no
artifacts, no directory, and no plugin acts on it. Naming one on the command line expands
to the credentials that name it, uniformly for every command
([ADR-0039](adr/0039-identity-is-a-core-entity-and-a-selector.md)).

| Attribute | Notes |
|---|---|
| `meta.description` | Free text. An identity carries nothing else; nothing is inferred from its name. |

### Device

One inventory record per physical token, referenced by name from the second key of a
[landing](#landing). Inventory is public — it holds the facts a credential needs to
name the token, never secret material.

| Attribute | Notes |
|---|---|
| `meta.description` | Free text. |
| `serial` | The token's serial, as the device plugin enumerates it. Public. |
| `provision.<applet>` | Declared per applet, and **declared by presence**: a block here is the instruction to provision that applet, and omission is the instruction not to. There is no `false`, the same way an undeclared SSH key is not an SSH key declared off. Its fields carry no defaults per [ADR-0005](adr/0005-no-protocol-level-defaults.md), so an empty block is refused. |
| `provision.<applet>.retries`, … | The applet's own policy fields — retry counters, and whatever else that applet's `oct`/`ykman` surface exposes. **Touch policy is not among them**: no applet has an applet-wide touch setting, so it is declared per [landing](#landing) instead ([ADR-0066](adr/0066-touch-policy-belongs-to-the-landing.md)). Cryptid invents no vocabulary here; these are the applet's own settings, stated because [ADR-0005](adr/0005-no-protocol-level-defaults.md) leaves them with no default. Provisioning is a wipe: `apply` on a drifted, already-provisioned applet resets it and reapplies these from stock, never converges a single field. See [ADR-0056](adr/0056-provisioning-is-a-wipe-and-rotation-is-the-only-in-place-operation.md). |
| `provision.<applet>.transports` | Where an applet's reachability is configurable, the transports to disable, **enumerated explicitly**. Never a sweep: `--disable-all` has a blast radius defined by whatever happens to be on the token. |
| `provision.<applet>.pins.<name>` | One producer declaration per PIN-like value the applet needs (a PIV `pins.user`/`pins.puk`, an OpenPGP `pins.user`/`pins.admin`/`pins.reset`, a management key). Exactly one of two spellings, no default: `{ prompt = true; }` for an operator-typed value, or `{ command = [ "argv" "..." ]; }`, read from a pipe and shown verbatim in `plan`. The applet's own format constraint (digit count, byte length, minimum length) is published by the plugin and validated against the producer's output before anything reaches the token — core runs each producer exactly once while satisfying the interaction budget, since a `command` producer's output cannot be known without running it and running it twice would mint two different values. See [ADR-0059](adr/0059-a-secrets-producer-is-declared-and-its-output-is-validated.md). |

Declaring `provision` for an applet is what makes cryptid hold that applet's PINs; nothing
declares that separately, because it follows. An applet cryptid does not provision is one
whose PINs are an operator interaction and whose keys cryptid will not reset. See
[ADR-0054](adr/0054-applet-provisioning-is-declared-by-presence.md) and
[plugins.md](plugins.md#device-secrets).

Each declared applet's PINs, PUK, and management key materialize as their own
`secret`-class artifact, one per applet, never one per token — provisioning OpenPGP alone
must not be able to rewrite a record holding PIV's PINs. The operator-facing file that
merges them per device is **not declared in schema**: its members are read off which
applets that device declares under `provision`, so there is no `members` list to write and
no way for it to disagree with what was actually provisioned. See
[ADR-0057](adr/0057-device-secrets-are-per-applet-with-a-derived-per-device-materialization.md),
[artifact-model.md](artifact-model.md#device-secrets-and-their-materialization), and
[plugins.md](plugins.md#device-secrets).

### Landing

One credential's residence on one device, declared at the top level and keyed by the pair:
`landings.<credential>.<device>`. Not a field on a credential, because one credential may
live on more than one token and each residence carries facts of its own — the slot, the
touch policy that slot was configured with, the fingerprint the token reports, and its own
generations. Keying by the pair rather than by an operator-chosen name makes uniqueness
structural and leaves no name that could drift from what it describes. See
[ADR-0064](adr/0064-a-landing-is-a-first-class-artifact.md).

| Attribute | Notes |
|---|---|
| `recipe` | The published recipe this landing is produced by, naming its **origin**: `generate-on-card` (entropy consumed on the token, no copy ever existed off it) or `copy-to-card` (material that exists elsewhere, copied here without disturbing the original). `pgp` publishes both; `age` and `ssh` publish only the first — FIDO2 cannot import at all, and `age-plugin-yubikey` exposes no import operation even though PIV itself has one. No default. See [ADR-0065](adr/0065-origin-is-a-recipe-and-discoverability-is-a-parameter.md). |
| `config` | The owning plugin's own options for this landing, in the applet's own vocabulary. Core validates the block's shape through the plugin's module and reads nothing inside it. |
| `config.touchPolicy` | The touch policy for this key on this slot, spelled as the applet spells it — `oct`'s `Off`/`On`/`Fixed`/`Cached`, `age-plugin-yubikey`'s `always`/`cached`/`never`. Mandatory, no default. `plan`'s binding touch count derives from it, and a token whose observed policy has drifted is a plugin `Finding`. See [ADR-0066](adr/0066-touch-policy-belongs-to-the-landing.md). |
| `config.slot` | Declared where the slot is a choice, absent where it is a fact. `age` takes one of PIV's twenty retired slots (82–95), mandatory and with no default, because auto-allocating into the first free slot is cryptid making a durable decision the operator would later have to reverse-engineer. `pgp` offers no such field: SIG/DEC/AUT follow one-to-one from `purpose`, and a field there would let an operator declare a contradiction. FIDO2 has no slots at all. |
| `config.application` | `ssh` only. The FIDO2 application string, which must begin with `ssh:` and is what lets `ssh-keygen -K` keep multiple resident credentials distinct. Mandatory, no default. |
| `config.discoverable` | `ssh` only. Whether the credential handle is stored on the authenticator (`-O resident`). Mandatory, no default: with it, `ssh-keygen -K` can regenerate the stub from the token; without it, the stub on disk is the only copy of the handle and losing it makes the key unreachable with the token in hand. See [ADR-0065](adr/0065-origin-is-a-recipe-and-discoverability-is-a-parameter.md). |

A landing's artifacts live at `<class>/<type>/<credential>/<device>/<generation>/`, one
level deeper than a credential's the same way a device secret's are
([state.md](state.md#layout)). Its public half — a certificate, a `.pub` — is plaintext
state; its [stub](#landing), where the tool keeps one, is `secret`-class and lives in the
vault ([ADR-0067](adr/0067-a-hardware-credentials-stub-is-secret-class.md)).

Evaluation adds `artifacts.secret`/`artifacts.public` to each flattened landing entry, one
per side that actually exists, each carrying its own `class` the same way a credential's or
an output's flattened entry already does. `artifacts.secret` is present unless the owning
plugin sets `landingHasSecret = false` (`pgp`'s only, since `oct` keeps no keyring) — a fact
the plugin declares rather than core special-casing a plugin by name
([ADR-0012](adr/0012-schema-is-a-nix-module-system-with-a-shared-base.md)).
`landings.<credential>.<device>` itself is still the one name `plan`, `apply`, `probe`, and
`proof` dispatch through; `path` addresses the two sides separately, as trailing
`.secret`/`.public` on that same name, resolving through `artifacts` rather than a
landing-specific case
([ADR-0081](adr/0081-a-landing-is-addressed-per-side-not-per-pairing.md)).

Two refusals at evaluation:

- **At most one landing of a credential may select `generate-on-card`.** Generating on-card
  twice mints two different keys wearing one name, which would break generations, the
  fingerprint comparison `probe` performs, and every merged public file. The refusal names
  its remedy: use `copy-to-card`, and note that a vault copy makes the credential `offline`.
- **A landing's `recipe` must be published by the plugin its credential resolves to**, the
  same way a group's is and for the same reason.

Landings move independently. A credential rotated while one of its tokens is in a drawer
leaves that landing stale, to be re-applied when the token is next in hand; a stale landing
is a `verify` PROBLEM rather than drift that self-heals.

### Group

| Attribute | Notes |
|---|---|
| `members` | Ingredient entries: a credential name, or a name plus whatever the selected `recipe` says may qualify it (see [Recipes](#recipes)). A bare string is an ingredient with no arguments and is the common case. No implicit membership — break-glass credentials join a group only if explicitly listed, per [Nothing is inferred](#nothing-is-inferred). Members share a `type`, because the materializer has to be unambiguous and that is the only thing today that makes it so. |
| `recipe` | The published recipe (see [Recipes](#recipes)) this group materializes by. `null` (the default) is a group with no proof to gate its `apply` on beyond the plugin's own default. |
| `output` | Filename of the materialization artifact, not a path. The directory follows from `class` and the members' type ([ADR-0023](adr/0023-artifact-paths-are-derived-not-declared.md)). |
| `class` | `secret` or `public`. Mandatory here — a group has no `exposure` to infer it from. |
| `policy` | Constraints checked at eval and at verify: `max-exposure`. |

A group carries one attribute nobody writes: `materializedBy`, the plugin that builds its
file, derived by the evaluator from the members' shared `type`. It is what core dispatches a
verb on, the same way a credential's `type` is
([ADR-0042](adr/0042-any-declared-artifact-is-a-verb-target.md)). The file lands at
`<class>/<materializedBy>/<group-name>/<generation>/<output>` — `output` names the filename
and nothing more.

### Recipes

A plugin publishes a menu of named **recipes** ([ADR-0048](adr/0048-a-plugin-publishes-recipes-and-a-recipe-owns-its-proof.md)):
an operation it performs on declared ingredients to produce a declared output together with
a proof that the output is what it claims. A group selects one by name in `recipe`; naming
one no plugin publishes, or one published by a plugin other than the one its members
resolve to, is refused at evaluation — the menu lives in the plugin's own schema module and
nowhere else, which is what makes the refusal unrepresentable rather than checked, the same
argument [ADR-0022](adr/0022-composed-plugin-set-derives-the-type-enum.md) makes for the
`type` enum one level down. A recipe's own module may contribute extra options an ingredient
carries — `age`'s and `pgp`'s `mutually-encryptable` need none, so a bare credential name is
a complete ingredient for either. `proof` dispatches on the selected recipe; a target with no
recipe — a lone minted credential, or a group that names none — still uses the plugin's own,
and a recipe's `apply` commits only if that recipe's own proof succeeds
([ADR-0044](adr/0044-a-plugin-proof-gates-its-own-irreversible-apply.md)).

All three plugins are migrated: there is no `policy.mutually-encryptable` boolean left
anywhere in the schema. `age` and `pgp` each publish a `mutually-encryptable` recipe;
`recipe = "mutually-encryptable"` is how a group asks either for the guarantee. `ssh`
publishes a *different* recipe, `grant-usable`, because "are these members mutually
encryptable" is unanswerable for a credential type with no encryption mode — not merely
false — so naming `mutually-encryptable` on an `ssh` group is refused the same way any
unpublished recipe name is, generically, rather than by a hand-written assertion.

### Output / mechanism

Outputs are a **separate top-level block**, not attributes nested on credentials. An
output's input may be a credential, a group, or another output — a QR encoding of a
paperkey backup takes the paperkey output as its input, not a credential — so nesting
under one owning credential would require picking an arbitrary owner where none exists.

| Attribute | Notes |
|---|---|
| `mechanism` | The transformation: `age-encrypt`, `pgp-paperkey`, `pgp-revoke`, `qrencode`. Checked against the published menu; naming one no installed plugin offers is refused, as an unpublished `recipe` is. |
| `config` | The mechanism's own arguments, in the publishing plugin's vocabulary. |
| `inputs` | **Derived**, never authored: the artifact references found in `config`. |
| `class` | `secret` or `public`. Mandatory. Picks the tree; the box beneath it follows from the artifact being transformed. |

A mechanism is named `<plugin>-<mechanism>` where a format owns the transformation and
bare where none does, and `config` is where its arguments live — `age-encrypt` takes
`config.material` and `config.recipients`, so which reference is the private material and
which is the recipient set is stated rather than positional. An earlier version had
`inputs` authored as a flat list, which could not say that. See
[ADR-0078](adr/0078-a-mechanism-is-published-in-a-menu-and-names-its-own-arguments.md) and
[ADR-0071](adr/0071-host-material-sealing-is-a-mechanism-the-age-plugin-publishes.md).

```nix
outputs."builder-sign-sealed" = {
  mechanism = "age-encrypt";
  class = "secret";
  config = {
    material = "alice/builder-sign";
    recipients = "may-decrypt-my-files";
  };
};
```

A single-reference mechanism looks the same, minus the extra argument names a
recipient-sealing one needs — `pgp-revoke` (ADR-0080) has just `config.material`, the
certification primary it revokes:

```nix
outputs."revoke-primary" = {
  mechanism = "pgp-revoke";
  class = "public";
  config = {
    material = "alice/primary";
  };
};
```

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
vocabulary and declared under that plugin's `config`. Core neither reads nor compares it:
equality across two spellings of a curve name is not compatibility, and only the plugin
that issued the vocabulary can judge it, per
[ADR-0038](adr/0038-judgment-follows-scope.md).

The current age break-glass key was generated as post-quantum, while `age-plugin-yubikey`
supports only conventional recipients. The two therefore **cannot be encrypted to
together** — meaning the break-glass key, in practice, does not currently function as one.
See [protocol.md](protocol.md#known-gaps).

That failure is exactly what a group's selected recipe should catch:

```
recipe = "mutually-encryptable"
```

*"Every member of this group must be usable as a recipient in a single operation alongside
every other member."* Naming the recipe is the operator's choice, in cryptid's vocabulary;
the enforcement belongs to `age`, whose own schema module contributes the assertion below
the recipe menu ([Recipes](#recipes)). Violations are still caught at evaluation time,
before anything is encrypted to a set that cannot actually be decrypted by all of it. This
— plus `proof`'s
functional round-trip — is why this stays a **soft** relation rather than a schema-level
hard link between the paired credentials: see
[Hard relations vs. soft relations](#hard-relations-vs-soft-relations).

The evaluation-time check is the cheap pre-refusal, not the whole enforcement. A group that
selects the recipe also commits its materialization only if a `proof` against it passes
([ADR-0044](adr/0044-a-plugin-proof-gates-its-own-irreversible-apply.md), which ADR-0048
folds ADR-0046's version of this same rule into), because the recipe's meaning is a claim
about what works rather than about what was declared.

For `age`, equality between algorithm strings is not the blunt approximation
[ADR-0024](adr/0024-algorithm-is-a-mandatory-shared-base-field.md) described. Age constrains
which recipients may share a file using stanza labels, and the rule is exact agreement with
no partial overlap: a `postquantum`-labeled stanza may not co-exist with an unlabeled one,
and the client refuses. Equality models that faithfully. The age plugin's `algorithm` is
therefore an enum of the format's own values (`x25519`, `mlkem768x25519`, growing when
hardware recipients arrive) rather than the free string `pgp` uses — the values belong to
the age spec, so recording them as an enum records a fact rather than a preference, and a
typo becomes a Nix refusal instead of a runtime error with the vault already open.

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
- a mechanism's input doesn't exist, or the dependency graph has a cycle — reachable
  through a credential's plugin reference exactly as it is through an output's `inputs`
  ([ADR-0040](adr/0040-credential-references-are-typed-edges-a-plugin-declares.md))
- a credential requiring hardware names a device that isn't declared
- a `provision.<applet>` block is empty, which asks for provisioning without saying what to
  provision — refused naming the fields that want values, because on the path that resets
  applets, guessing at intent is the wrong instinct
- a declared transport disable would strand an applet the same device declares
- a `provision.<applet>.pins.<name>` (or the management key) has no producer selected —
  neither `prompt` nor `command` — since there is no default spelling
  ([ADR-0059](adr/0059-a-secrets-producer-is-declared-and-its-output-is-validated.md))
- a `provision.<applet>.pins.<name>` producer's output fails the applet's published format
  constraint — this one is not an evaluation-time check at all, since a `command` producer
  has to run to have an output and can only be run once
  ([ADR-0060](adr/0060-a-pin-requirement-names-a-device-secret-and-a-role.md)). It is
  refused where it can be: core runs the producer while satisfying the interaction budget,
  before any verb has mutated anything, and the plugin checks the result against the
  constraint at the top of `apply`, before the first hardware call
- a group requires mutual encryptability and its members' algorithms are incompatible
- a credential omits `rotationCadence` or `algorithm`, or the schema omits `schemaVersion`
- a reference dangles: a group member, a credential's `identity`, or any
  reference a plugin declared among its `config` options
  ([ADR-0040](adr/0040-credential-references-are-typed-edges-a-plugin-declares.md))
- a plugin's own assertion fails — that a group's members require mutual
  encryptability but record incompatible algorithms, for instance
- a declaration carries an attribute no module declares, which is the module system's
  own default and is accepted deliberately (the parked `extension.<name>` escape hatch in
  [unplanned-feature-ideas.md](unplanned-feature-ideas.md) is refused, not merely unbuilt)

Placement is absent from that list on purpose. A `secret`-class artifact cannot be
written into the public subtree, because no one writes a path at all — see
[ADR-0023](adr/0023-artifact-paths-are-derived-not-declared.md). Checking the tree on
disk is `verify`'s job.

Catching these at eval — before touching hardware — is most of the point. Every entry
here has a fixture under `tests/schema/refused/` that must fail to evaluate; a validator
with no failing test proves nothing. The exception, and a deliberate one, is every refusal
under `devices.<name>.provision`: an empty block, a stranded transport, an unselected PIN
producer, and a producer whose output fails its constraint — four in total, all designed
here and not yet built, so all four land with the device plugin and their fixtures land
with them. This exception list must not quietly grow past what is named here — the two new
producer refusals join the pre-existing pair under the same deferral, not a separate,
silent one. The fixtures are inputs to `checks.schema`, so they change with the evaluator
that reads them, not with this document.

## Nothing is inferred

An earlier draft leaned toward `meta.recovery = "breakglass"` implicitly creating a second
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

- **SETTLED:** host-material sealing is a cryptid subfeature, not an external tool — the
  `age-encrypt` mechanism the `age` plugin publishes
  ([ADR-0071](adr/0071-host-material-sealing-is-a-mechanism-the-age-plugin-publishes.md)),
  because the operation needs the opened vault's `secret`-class material and no external
  tool may have that. Cryptid seals to the operator's own recipients and stops there; the
  hop to a host belongs to whatever deployment system owns it.

  The file-path half of this question is settled too:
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
  `purpose` for plugins that need it (in the plugin's `config`, since a plugin needing it
  is exactly what would make it not universal) — but this raises its own question before it can be
  built: `algorithm`, `exposure`, and the identity reference machinery all
  assume a credential has exactly one `purpose` to check against (a certifying primary
  must be `purpose == "certification"`), so multi-capability isn't just an
  additional field, it touches every place `purpose` is currently compared as a scalar.
  No shape committed; recording the gap so it isn't rediscovered from scratch.
