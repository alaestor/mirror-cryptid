# Plugins

## Surface

**Owns:** plugin and backend kinds, their verb contracts, capability and
interaction-requirement declaration, and multi-target invocation.

**Defers:** what recipes produce → [artifact-model.md](artifact-model.md). Specific tool
invocations, and how a plugin is packaged and composed into a build →
[tooling.md](tooling.md#plugin-distribution). Concrete schema syntax →
[schema.md](schema.md).

---

## YAGNI warning, up front

> Writing a general plugin ABI for three plugins you already have and already understand is
> how this project dies.

The **data model** — kinds, verbs, `requires:` — is worth designing carefully in advance.
The exact **wire format** between core and a plugin process is not; it should be
*discovered*. Recommended order:

1. Implement PGP concretely, with no abstraction. Let it be ugly.
2. Implement age. Notice what it wants to share.
3. Implement SSH. Extract the contract only where the third one fights the shape.

The kinds and verb contracts below are committed, and so is the serialization — see
[Interface style](#interface-style). What stayed open was the *shape* of the messages: what
`plan` returns, how a `requires:` manifest is encoded, what `probe` reports.

Three plugins have now been written and the extraction has happened. What it found is
recorded in [What the contract is](#what-the-contract-is), and the headline is that the
answer was mostly *less* than expected: `export`, `describe`, and `probe`'s `observed` came
out of three plugins with three shapes each, and agreeing a fourth would have been the ABI
this warning is about.

## Two categories: plugin and backend

Cryptid has two shapes of external component, and they are not the same thing:

- **Plugin** — an *extension*: adds a credential or mechanism capability. Three kinds,
  below.
- **Backend** — an *infrastructural dependency* cryptid's core relies on. Currently only
  the vault. Not credential- or mechanism-shaped, has its own verb set, and is never
  called a plugin.

Naming is provisional, but the distinction itself isn't: a backend produces no artifact
and isn't optional the way a plugin capability is — cryptid cannot run without *a* vault
backend, whereas it can run with zero mechanism plugins installed.

## Three plugin kinds

The three kinds partition **capabilities, not packages**. One package may publish a
credential type *and* mechanisms over that type's format — `age` publishes the `age`
credential and the `age-encrypt` mechanism — because the plugin that owns a format owns
operations on it ([ADR-0071](adr/0071-host-material-sealing-is-a-mechanism-the-age-plugin-publishes.md)).
A package that is *only* a mechanism exists where no format owns the transformation.

### Mechanisms — the ordinary case

Pure transformations: inputs in, outputs out. QR encoding, paperkey, merging public keys,
extracting a certificate from a key, importing into a tool keystore, sealing host material.

These are the *normal* case: deterministic, consuming only inputs that can be read again,
so they need no consent and re-run freely. Nothing about them is special-cased.

A mechanism is named `<plugin>-<mechanism>` where a format owns it — `age-encrypt`,
`pgp-paperkey` — and bare where none does. `qrencode` encodes arbitrary bytes and knows no
format, so it is a plugin in its own right with a bare name. The test is the underlying
tool's own scope: paperkey parses OpenPGP secret-key packets and cannot consume an SSH or
PEM key, so `pgp` owns it. Core publishing an unscoped mechanism — something purely
OS-level — stays available and is not needed yet.

Naming a mechanism no installed plugin publishes is refused at evaluation, and a mechanism
names its own arguments in a `config` block on the output rather than reading a positional
`inputs` list. See
[ADR-0078](adr/0078-a-mechanism-is-published-in-a-menu-and-names-its-own-arguments.md) and
[schema.md](schema.md#output--mechanism).

> [!NOTE]
> Mechanisms are a closed set: each one is published by a plugin, so a transformation
> cryptid doesn't ship has no expression short of writing one. An escape hatch letting a
> mechanism be an operator-supplied command was considered and is **not** wanted. Its
> motivating case — transforming material against a public key cryptid never minted, a
> host's SSH key or a colleague's certificate — is served instead by the path query: the
> operator locates the material and performs the transformation outside the artifact graph,
> unproven and unversioned. Naming foreign material inside the schema remains a deliberate
> non-goal, and the graph keeps the property that everything in it is versioned and
> provable. See
> [ADR-0079](adr/0079-cryptid-answers-a-path-query-and-does-not-export.md).

**Sealing host material** — age-encrypting a private key so it can leave the vault at all
— is a mechanism rather than a separate category or an external tool. Mechanically it's an
ordinary transformation (private material plus recipient public keys in, an encrypted blob
out), and the deciding factor for keeping it inside cryptid isn't the transform shape, it's
the confidentiality-class invariant: the operation needs the opened vault's `secret`-class
material, and nothing outside cryptid should ever touch that. An external tool doing this
would need either direct vault access (a containment break) or cryptid to hand out raw
private material — neither is acceptable. It is `age-encrypt`, published by the `age`
plugin ([ADR-0071](adr/0071-host-material-sealing-is-a-mechanism-the-age-plugin-publishes.md)).

Cryptid seals to the operator's *own* recipients, never to a host's key. There is no way to
name material cryptid did not produce, deliberately: the sealed blob is handed to whatever
deployment system owns the last hop — agenix, typically, whose own rekey re-encrypts it to
the target host. Once produced, the sealed secret is versioned like any other derived
artifact: it goes stale and is regenerated when its material or its recipient set changes,
the same dependency-graph mechanism that already re-derives a group's merged
`recipients.txt` when membership changes. Its currency is judged by those inputs' generations
and never by comparing bytes, since age ciphertext is randomised.

### Credential plugins — the unusual case

`pgp`, `age`, `ssh`. Unusual because they consume entropy and touch hardware — inputs that
can never be read a second time — so what they produce can never be reproduced, only
created anew.

Each owns its credential type end to end, **including how it lands on a token** — because
each uses a different applet (OpenPGP, PIV, FIDO2) with genuinely different mechanics that
share little worth abstracting over. What they share is the *shape* of the result, not the
mechanics: a [landing](#landing-a-credential-on-a-token) is core's entity, and each plugin
fills its `config` in the applet's own words.

### Device plugins — the token itself

`yubikey`. Owns the *device* lifecycle: reset, PIN/PUK/management-key policy, touch
policy, retry counters, attestation, serial enumeration. This is the legacy `yubi-reset`
and friends, and it has no business knowing what age is.

> [!IMPORTANT]
> A device plugin must not be a hub that knows about every credential type — that is the
> design trap. Credential plugins **declare dependencies on device capabilities**
> ("I need the OpenPGP applet, admin PIN, one touch") rather than the device plugin
> knowing how to provision an age key. This is deliberate even where a credential type's
> landing mechanics differ completely from another's (PGP's subkey-to-card binding vs.
> `age-plugin-yubikey`'s resident-key mechanics) — that difference lives entirely in the
> credential plugin, never in the device plugin.

### Device inventory

A hardware credential names the physical token it lives on, but not by repeating the
token's facts on every credential entry. The device plugin owns one inventory record
per token (name, serial, purpose); a [landing](#landing-a-credential-on-a-token)
(`landings."alice/card-sign"."yubikey-primary"`) references that record by name. Renaming a
token or replacing a lost
one is a one-place edit, not a find-and-replace across every credential that lived on it.

### Device secrets

Device inventory is public: name, serial, purpose, the facts a landing's device key
references. A token also has secret administrative material —
PINs, a PUK, a management key — needed to provision or reset it, and that material doesn't
fit the schema at all: it isn't a `Credential` (it authenticates the operator to the
device, not on anyone's behalf), and it can't be schema-declared without putting secret
material in Nix source, which no-lock-in already rules out for cryptid's own state.

A **device secret** is the vault-resident answer, and it is scoped **per applet, not per
token**: provisioning OpenPGP produces one `secret`-class artifact, provisioning PIV
produces another, and an applet absent from `provision` has no device secret at all. One
record per token would silently vary with which applets happen to be declared, and
provisioning OpenPGP alone would rewrite a record holding PIV's PINs — a write to material
this plugin was told not to manage, the same failure applet-scoped convergence (below)
exists to rule out. Minting one consumes entropy and a hardware interaction, so it can
never be reproduced; it gets exactly the treatment anything else in that position does —
versioned as a generation, committed only after the plugin's own checks pass, and *before*
the material is written to the token, so the unrecoverable failure (a PIN live on a token
cryptid never recorded) is unreachable. It lives under `private/yubikey/<device-name>/`,
keyed by applet, the same convention every credential-type subdirectory already follows
([state.md](state.md#layout)). See
[ADR-0057](adr/0057-device-secrets-are-per-applet-with-a-derived-per-device-materialization.md)
and [ADR-0056](adr/0056-provisioning-is-a-wipe-and-rotation-is-the-only-in-place-operation.md).

**Provisioning is a wipe.** There is no in-place convergence for a policy field — which
fields are freely changeable is vendor-and-firmware trivia nobody can hold accurately, and
a table of it would be the policy branching [ADR-0003](adr/0003-rules-forbid-policy-branching.md)
forbids. `apply` on a drifted, already-provisioned applet resets it and configures it from
stock; `plan` says so before the operator agrees. **Rotation is the one exception**, and a
different axis: rotating a PIN is non-destructive and universally supported, so it mints a
new generation of that one device-secret artifact and applies it with the PIN-change
command, applet contents untouched. `plan` says which of the two a step is, and never mixes
them in one step.

**A secret's producer is declared; its output is validated.** For each PIN-like value the
plugin publishes the applet's own format constraint — a PIV PIN is 6–8 digits, an OpenPGP
PIN is 6 or more characters, a PUK is 8 digits, a management key is 24 bytes — and the
operator declares how it is produced: `{ prompt = true; }` for an interactive value, or
`{ command = [...]; }`, an argv read from a pipe and never a shell string, so it appears
verbatim in `plan` before anything runs. The plugin validates the producer's output
against its published constraint before it goes near the token; a producer left unselected
is refused at evaluation time, and one whose output does not conform is refused before the
value reaches hardware rather than by discovering it there. Those are two different
moments on purpose: an unselected producer is visible in the schema, while a `command`
producer's *output* is not knowable until it runs, and it can only run once — entropy
spent twice is two different PINs, so there is no running it for `plan` and again for
`apply`. Core runs each producer exactly once, when it satisfies the budget and before any
verb has mutated anything; the plugin checks what came out against its own published
constraint at the top of `apply`, before the first hardware call. The constraint is a
floor on format, never on entropy — cryptid cannot tell a weak producer from a strong one,
and an operator naming an external command owns whether it is on `$PATH`. `prompt` is not
special-cased in core: it is a producer whose implementation is an operator interaction,
joining the touch/PIN drumbeat below exactly like a vault-resolved PIN does.
See [ADR-0059](adr/0059-a-secrets-producer-is-declared-and-its-output-is-validated.md).

A device secret holds several values at once, and the plugin that mints them is usually
not the plugin that needs them — `pgp` moving a subkey onto a card wants an admin PIN
`yubikey` wrote. So the payload's shape is **core's convention, not the minting plugin's**:
`role=value`, one per line, in a file core names. Roles stay opaque to core, which knows
only how to pull one named value out and hand it to whoever declared `pin:` for it; what
roles an applet has and what shape each must take remain the device plugin's. The
alternative — a credential plugin reading a device plugin's artifacts — is the coupling
[ADR-0050](adr/0050-no-shared-plugin-library-yet.md) rules out. See
[ADR-0061](adr/0061-a-role-keyed-secret-payload-is-cores-convention.md).

Once provisioned, a credential plugin that declares `pin: yubikey-primary.openpgp.admin`
or similar in its `requires:` block gets that material resolved from the open vault
automatically, not by re-prompting the operator every session — the vault already holds
it, so there's nothing to ask for after the first time. A missing device secret is a
decision the same way a missing minted credential is (the operator provisions it), never
something silently
regenerated. See [tooling.md](tooling.md#pin-puk-and-management-key-handling) for how
`oct`/`ykman` actually receive this material once resolved, and
[ADR-0019](adr/0019-device-secrets-are-vault-resident-artifacts.md) — amended by
ADR-0057 above for granularity, its class/versioning/atomic-commit reasoning otherwise
unchanged.

### The device secrets file: a derived materialization, not a second artifact kind

The operator still wants to read *one* file per token, the thing the legacy
`yubicodes.env` was actually good at. Cryptid already has the shape for that: the
per-device file is a **materialization** over the per-applet device secrets, the same
relationship `recipients.txt` has to the age credentials it merges
([artifact-model.md](artifact-model.md#groups)). It is **derived, not declared** — its
members are exactly the applets that device declares under `provision`, so declaring
`provision.openpgp` is what puts OpenPGP's secrets in the file, and there is no
`members` list an operator writes or could get out of sync with `provision`. It is
otherwise an ordinary target: it has a name, a path, and generations, `apply` builds it,
`probe` reports whether it still matches the current generation of each applet's secret,
and it is reachable by a typed edge like anything else declared
([ADR-0042](adr/0042-any-declared-artifact-is-a-verb-target.md),
[ADR-0040](adr/0040-credential-references-are-typed-edges-a-plugin-declares.md)). Only the
current generation of each applet secret is materialized, so a rotated PIN never lingers in
the file the operator reads.

The file's format is `KEY=value`, chosen for the recovery invariant: legible by eye and
`source`able with nothing installed. Cryptid is not a reader of it — a device secret is
resolved from the artifact and delivered by descriptor exactly as every other secret is,
never by parsing this file back — so sourcing it is a documented convenience whose cost
(every PIN lands in a process environment) is stated in the file's own header, not a
mechanism cryptid depends on. `recover` renders its answer from the same per-applet
artifacts rather than pointing at this file. See
[ADR-0058](adr/0058-the-secrets-file-is-operator-facing-and-cryptid-never-reads-it-back.md).

### Applet provisioning is per applet, and declared by presence

A token is not necessarily cryptid's. An operator may want the OpenPGP applet provisioned
while PIV holds credentials issued by an employer, or may want nothing provisioned at all
and merely to name an existing FIDO2 key. Provisioning is therefore declared per applet, by
the presence of a `provision.<applet>` block on the device
([schema.md](schema.md#devices)); omission is the signal, and there is no `false` to write.

A declared applet is one this plugin provisions — PINs, PUK, retry counters, policies —
which means it minted that material and holds it as a device secret. `private/yubikey/<device-name>/`
therefore holds records only for provisioned applets, and its absence for an applet is the
on-disk expression of the same fact the schema declares.

**Whether cryptid holds an applet's PINs is not declared separately; it follows.** For a
provisioned applet, PINs resolve from the open vault and a pinentry prompt is a *failure* —
the material was supposed to be there. For an unprovisioned applet, every PIN is an
operator interaction, obtained interactively and then delivered onward by descriptor
exactly as a vault-resolved one is. Provenance changes nothing after the moment of
acquisition.

**Landing a credential is orthogonal to provisioning the applet.** `apply` on a credential
targeting an unprovisioned applet is legal: cryptid writes the slot and prompts for the
PIN, and touches no PIN, PUK, retry counter, or reset. This is the strongest form of the
no-hub warning above — the device plugin's provisioning story and the credential plugins'
landing stories are independent axes, and the only thing coupling them (PIN provenance) is
resolved in core's precheck rather than in either plugin.

**Cryptid touches only the applets it was told to touch.** Convergence is applet-scoped
(`oct system factory-reset`, `ykman piv reset`), never device-wide, on any token with an
applet cryptid was not told to provision; transports are disabled by explicit enumeration
rather than `--disable-all`; and `plan` names, per applet, what each step destroys. See
[ADR-0054](adr/0054-applet-provisioning-is-declared-by-presence.md) and
[ADR-0055](adr/0055-cryptid-touches-only-the-applets-it-was-told-to-touch.md).

**A reset is announced with the credential names it endangers, not by the device plugin.**
`ykman piv reset` destroys every key resident in the PIV applet, and the operator agreeing
to a reset needs to know what that costs in terms they declared, not in terms of an applet
they may not think of by that name. Enumerating "which credentials live on this applet" is
exactly the hub behaviour the no-hub warning above forbids the device plugin from doing —
it would mean the device plugin knowing about every credential type's landing facts. So
**core** does the enumeration, and a [landing](#landing-a-credential-on-a-token) is what it
enumerates: `landings.<credential>.<device>` names the pair directly, and the credential
plugin's own `describe` names the applet it lands on. Core reads them off and annotates the
reset step in `plan`'s output — and the sentence `apply` asks the operator to agree to — with the credentials it
names. The device plugin still originates and executes the reset; it just never has to know
what is riding on it.

The enumeration is applet-scoped, because the reset is: wiping PIV does not endanger the OpenPGP
subkeys on the same token, and naming them would be the false alarm this section exists to
prevent. A credential type that lands nothing on hardware names no applet and is never
endangered. Which step is a reset at all is the plugin's own report rather than core's
inference — see
[ADR-0062](adr/0062-a-plugin-reports-destructiveness-rather-than-core-inferring-it.md).

### The credential verb contract, applied to a device

A device secret's `proof` uses the same contract every credential's does, with the
answer given the applet's own meaning: `proof` succeeds when the stored PIN, PUK, or
management key still authenticates against the token. Unlike a credential's hardware
`proof`, this one does not cost a touch — it costs a **retry decrement**, the applet's own
budget for a wrong PIN, so `proof` on a device secret is not a free, unlimited check the way
a touchless `verify` is. `requires:` and the touch/retry announcement below account for it
the same way they account for anything else that spends a limited resource.

## Landing a credential on a token

A **landing** is one credential's residence on one device, declared as
`landings.<credential>.<device>` and addressable as a verb target of its own
([ADR-0064](adr/0064-a-landing-is-a-first-class-artifact.md),
[schema.md](schema.md#landing)). It is core's entity rather than a plugin's, for the reason
the no-hub warning above gives from the other direction: core needs to read it, to enumerate
what a reset endangers and to budget the touches a landing's policy implies, and a block core
validates but never reads is not something core can enumerate.

What lives inside it is entirely the plugin's, in the applet's vocabulary and no shared one:

| | `pgp` (OpenPGP) | `age` (PIV) | `ssh` (FIDO2) |
|---|---|---|---|
| Origin recipes | `generate-on-card`, `copy-to-card` | `generate-on-card` | `generate-on-card` |
| Slot | derived from `purpose` (SIG/DEC/AUT) | declared, one of the retired slots 82–95 | none; `application` discriminates |
| Touch policy | `oct`'s `Off`/`On`/`Fixed`/`Cached`, per slot | `--touch-policy` per identity | `-O no-touch-required`'s absence |
| Stub | none — `oct` keeps no keyring | `AGE-PLUGIN-YUBIKEY-1...` identity | the `-K`-retrievable handle file |
| Discoverability | always | always (slots are scanned) | declared (`-O resident`) |

Three consequences a plugin implementing one has to honour:

- **A landing's `apply` is destructive at slot granularity.** Writing PIV retired slot `82`
  destroys whatever was in slot 82, and writing the OpenPGP SIG slot destroys the subkey that
  was there. The step reports itself destructive under
  [ADR-0062](adr/0062-a-plugin-reports-destructiveness-rather-than-core-inferring-it.md), and
  core annotates it with the landings it endangers, exactly as it does a reset — a landing
  that silently overwrote a slot cryptid was not told to touch would be the failure
  [ADR-0055](adr/0055-cryptid-touches-only-the-applets-it-was-told-to-touch.md) forbids one
  level finer.
- **`probe` reads the applet's own status, and it reads it without a PIN.** `oct status`
  reports each slot's fingerprint, algorithm, and `touch_policy`, which is enough to answer
  `exists`, to compare the landed generation against the credential's current one, and to
  notice a token whose touch policy has drifted — the last returned as a `Finding`, since
  touch policy lives in the landing's `config` and judgment follows scope
  ([ADR-0038](adr/0038-judgment-follows-scope.md)).
- **`proof` runs against the landing, and owes the cheapest proof that discriminates.** The
  gate in [ADR-0044](adr/0044-a-plugin-proof-gates-its-own-irreversible-apply.md) applies at
  this granularity, so its touches are declared in the landing's own `plan` and announced
  before the operator agrees to anything.

## Plugin verb contract

| Verb | Purpose |
|---|---|
| `describe` | Capabilities, supported purposes, schema attributes understood |
| `plan` | Given desired state, report what would be done. Never mutates. |
| `apply` | Perform the recipe. Produces declared outputs. |
| `probe` | Report observed reality. **Mandatory** — `verify` depends on it. |
| `proof` | Prove one target functions. **Mandatory** — the answer may be `not-applicable`. |
| `export` | Emit public material |
| `recover` | The steps for using this material with cryptid gone. **Mandatory.** |

These verbs are the interface *between* a plugin executable and cryptid core — cryptid
core invokes them; nothing about them appears in the schema, which only declares what
exists, not how it's operated on.

Three are non-negotiable, each for its own reason. `probe` is what makes the record a cache
rather than an authority, per [artifact-model.md](artifact-model.md#verify). `recover` is
what keeps no-lock-in from being a per-plugin courtesy
([ADR-0032](adr/0032-recover-is-a-mandatory-plugin-verb.md)). `proof` is mandatory because
whether there is anything to prove varies by *target*, not by plugin, so declining has to be
something a plugin says rather than something core infers from a missing implementation
([ADR-0043](adr/0043-proof-is-mandatory-and-answers-per-target.md)).

### What the contract is

A behaviour is **contract** if and only if a third party's plugin is unusable without it;
everything cryptid's own plugins merely happen to share is **convention**, and convention is
free to differ. The floor under that test is core's own correctness. Contract, then: the
JSON-on-stdio framing, the verb set, descriptor delivery, `probe`'s `facts`, the requirement
declarations below, and the shapes core itself parses. Convention: everything else.

The consequence is deliberately counterintuitive and will otherwise be "fixed" by someone
in good faith. `pgp`'s `export` returns a certificate, `age`'s returns `recipient`, and
`ssh`'s returns `line` *and* `path` — because what an operator wants from an SSH key is
usually text to paste rather than a path to a file of cryptid's. Nothing but `explain` and a
human reads any of them, so three shapes is the correct number of shapes. The same holds for
`describe` and for `probe`'s `observed`. The conformance harness asserts that a plugin
*answered in the contract's shape*, never which vocabulary it used inside its own answer:
a plugin whose `export` returns a key core has never heard of is conformant. See
[ADR-0047](adr/0047-the-plugin-contract-is-small-and-versioned-by-an-integer.md).

A plugin declares its contract version in `describe`'s answer — one fact, one source, the
call [ADR-0029](adr/0029-the-schema-is-evaluated-at-runtime-not-frozen-into-the-build.md)
already made for the schema. It is a single monotonic integer, `contract`. Core refuses one
it does not recognise, loudly, and never negotiates: there is one implementation of core,
and a semver range whose failure mode is a silent non-match is less legible than a refusal
naming two numbers. `plugins.described` is where core does this — an unrecognised version
fails there, before any other verb is even attempted.

### The conformance harness

`cryptid conformance FIXTURE.json` is what "conformant" cashes out to (`src/cryptid/
conformance.py`, plan/06/10). Point it at any plugin executable on `$PATH` — a fixture
names the executable's `type`, one target it should recognise, and the schema fragment
that target lives in — and it calls every verb the contract names, in the order core would
(`apply` before `probe`/`export`/`recover`/`proof`, so the later ones have real material to
answer about), and checks only what "What the contract is" above says is contract: the
shape of `requires`/`actions`, `probe`'s `facts.exists` tri-state, `proof`'s tri-state,
`export` and `recover`'s outer shape, and the two shut-vault rules below. It never inspects
`observed`, `export`'s inner keys, or any other convention — a plugin whose `export`
returns a key this harness has never heard of is conformant, on purpose.

Two rules get their own check because they are the contract's, not convention's:

- **`plan` may never overstate destruction with the vault shut** ([ADR-0062](
  adr/0062-a-plugin-reports-destructiveness-rather-than-core-inferring-it.md)): no
  `destructive: true` action is answered against a pristine, unopened vault. A plugin
  that instead refuses `plan` outright there is not failed for it — declining rather than
  guessing is the sanctioned alternative, and a generic harness has no vocabulary to tell
  that refusal apart from a broken plugin, so it is reported and does not affect the
  verdict.
- **`probe` may never report a definite `exists` it cannot know**: if a verb's own
  `describe` ceiling requires `vault-unlocked`, its answer against a pristine, unopened
  vault must report `facts.exists: null`, never `true` or `false`.

Three tiers exist: a fake core (asserting wire shape only, against throwaway material this
harness owns), simulated hardware, and real hardware. A verb's eligible tier is read off
its `describe` ceiling, never hardcoded and never read off `plan`: anything beyond
`vault-unlocked` in that ceiling makes it a hardware verb, and a hardware verb's eligible
tier is `simulated` by default, never `real` — a suite that defaulted to spending real
touches or retries could not run unattended. `fake` is always eligible; `simulated` and
`real` must be opted into, per run, via `cryptid conformance --tier TIER` (repeatable) or
the `CRYPTID_CONFORMANCE_TIERS` env var (comma-separated, read as the CLI flag's default —
the flag adds to it, never replaces it). Until a tier is registered for a run, its verbs
are reported `skipped`, which is not a failure; only `nonconformant` is. Per-verb checks
aggregate to one verdict per plugin, `nonconformant` if anything is, `conformant`
otherwise — a plugin that declines a verb outright for every target (`not-applicable`,
ADR-0043) is conformant, same as core reads it.

`checks.conformance` (`modules/core/checks.nix`) runs fake-tier only, gating —
[[plan/07-hardware-simulation]]'s doubles are the `simulated`-tier provider, but spending
them on every `nix flake check` would be slow and would need pcscd/a mount namespace
([[hardware-double-harness-works-in-sandbox]]), so that composition is opt-in instead:
`nix run .#conformance-simulated -- FIXTURE.json` (`modules/core/hardware-double.nix`)
wraps the same subcommand with `CRYPTID_CONFORMANCE_TIERS=simulated` and the hardware-
double harness underneath, non-gating, never part of `nix flake check`.

Fixtures come in two kinds, matching the schema's own `credentials`/`landings` split
(`tests/conformance/pgp.json`, `age.json`, `ssh.json` for the former;
`pgp-landing.json`, `age-landing.json`, `ssh-landing.json` for the latter) — a plugin's
landing verbs (`generate-on-card`, card-resident material) are a separate concern from its
lone-credential verbs, with their own `describe` ceiling and their own hardware
requirements, so both kinds are expected per plugin, not just one. `ssh-landing.json` is
`skipped` at every tier this harness knows today: `plugin_ssh` registers no
`simulated`-tier double, so its landing `apply` reports `skipped` rather than `conformant`.
That is the honest answer for now rather than a permanent one — ADR-0052's FIDO2 exclusion
was struck as defective (it mistook CTAP-over-USB-HID for the whole protocol; the
contactless binding is ISO 7816 over PC/SC, which the double already speaks), so a
`simulated` tier here is buildable and filed as
`plan/07-hardware-simulation/16-the-fido2-responder-answers-ctap2.md`.

Ships two ways: `cryptid conformance` is the subcommand a third-party author runs against
their own executable, and `checks.conformance` is cryptid's own composition, running all
six first-party fixtures (`tests/conformance/*.json`) against the pinned toolchain, so a
break in any of them fails `nix flake check` the same way a break in `selftest` does.

### What `plan` may say, and in which direction it may be wrong

`plan` is called before anything is unlocked or resolved — routinely with the vault shut,
because it is the one verb that costs nothing to run and opening the vault to answer it
would end that. So a plugin will sometimes be asked what it would do without being able to
see what is already there, and the contract fixes which way it may err.

**`plan` may overstate the work it would do, and must never understate it.** With the vault
closed, `ssh` cannot tell whether a key already exists, so it reports the mint and declares
the unlock; `apply` re-checks with the vault open and does nothing if the key is there.
Overstating is free because the work is idempotent — the same reason `mkdir -p` on an
existing directory is not a lie — and understating is not, because core's confirmation
before generative work is gated on what `plan` said. A plugin that could understate would
make "no irreversible work without agreeing to it first" conditional on a guess.

**`plan` may never overstate destruction.** The direction reverses here, because a wipe is
not idempotent and the operator will have *already agreed to it* by the time `apply` finds
out it was unnecessary. A plugin that cannot tell whether a step is destructive refuses and
says why, rather than assuming the worst. `plugin_yubikey` is the specimen: with the vault
shut it cannot read which roles are already provisioned, cannot tell a rotation from a
reset, and refuses `plan` outright rather than announcing a wipe that was never declared.

**An action says whether it destroys something**, in a `destructive` boolean alongside
`kind`. It is deliberately not a third value of `kind`: a reset is *both* generative and
destructive, and one field carrying both would lose whichever it did not say. Absent means
not destructive. The plugin reports it rather than core inferring it, because the plugin is
the only thing that knows and a second derivation in core would be free to disagree — the
same argument [ADR-0031](adr/0031-a-plugin-supplies-the-commands-core-prints.md) makes about
printed commands. See
[ADR-0062](adr/0062-a-plugin-reports-destructiveness-rather-than-core-inferring-it.md).

This rule is stated for `plan` because `plan` is the verb whose answer an operator agrees
to — `probe` and `proof` never announce an action core will run, so there is nothing for
either of them to overstate or understate in the same sense. `probe` has its own,
narrower version of the same discipline: see "What `probe` answers" below for `exists`'s
tri-state. `proof` has none to state, because it is never called except with the vault
already open — `apply` runs it inline, and `cryptid proof` computes its budget from `plan`
first, which (per the rule above) always declares `vault-unlocked` on any target `proof`
would otherwise be asked about with the vault shut.

### Who owns an artifact's bytes

**The plugin does, and a tool's output is an input to the plugin rather than the artifact
itself.** `ssh-keygen` fills a public line's comment field with `user@host` at generation
time; the field is free text OpenSSH ignores entirely, and a group's `probe` compares the
merged file byte for byte, so a comment that drifts makes a re-derivation look like a
change. `plugin_ssh` therefore writes the line itself from the fields the tool printed,
substituting the credential's own name. That is not a liberty the plugin took — it is the
same rule as "normalizing is the plugin's job, not core's" one level down, applied to the
tool instead of to core. Byte-stability of an artifact is the owning plugin's guarantee to
make.

### Recipes: what a plugin offers

The unit a plugin implements is a **recipe** — an operation over declared inputs producing a
declared output and a proof that the output is what it claims. See
[artifact-model.md](artifact-model.md#recipes) for the concept and
[ADR-0048](adr/0048-a-plugin-publishes-recipes-and-a-recipe-owns-its-proof.md) for the
decision. Its plugin-facing consequences:

- **A plugin publishes its menu in its own schema module**, never in `describe`. That is the
  only arrangement where selecting a recipe the plugin does not offer is *unrepresentable*
  rather than checked, which is [ADR-0022](adr/0022-composed-plugin-set-derives-the-type-enum.md)'s
  argument for the `type` enum one level down. Declaring it in both places would be the
  two-copies-one-can-be-wrong failure ADR-0043 named.
- **The selected recipe reaches the plugin through the manifest**, which it already receives
  in full. No new wire field exists.
- **A recipe owns its proof**, and `proof` dispatches on the target's selected recipe rather
  than branching inside one plugin-wide implementation. Age's round trip and SSH's
  per-member signature check are two recipes' proofs. A target with no recipe — a lone
  minted credential — uses the plugin's own.
- **A recipe's `apply` commits only if that recipe's proof succeeds.** This is
  [ADR-0044](adr/0044-a-plugin-proof-gates-its-own-irreversible-apply.md) with one
  vocabulary instead of two:
  [ADR-0046](adr/0046-mutually-encryptable-gates-a-groups-apply-on-a-proof.md)'s
  `mutually-encryptable` becomes a recipe both `age` and `pgp` publish, rather than a
  property core understands. The `ssh` plugin cannot be asked it — `authorized_keys` is a
  disjunction of grants, so "usable as a recipient alongside every other" is unanswerable
  there rather than false — so `ssh` publishes a different recipe, `grant-usable`, and
  naming `mutually-encryptable` on an `ssh` group is refused generically, the same way any
  unpublished recipe name is, rather than by a hand-written assertion.

### Mechanisms: the same menu, one block over

A plugin's schema module publishes `mechanisms` beside `recipes`, and the two behave
alike: naming a mechanism no installed plugin publishes is refused at evaluation, for
ADR-0048's reasons unchanged. The difference is what the menu entry carries. A recipe's
module qualifies a group's *ingredients*; a mechanism's module declares the arguments the
output itself takes, layered into `outputs.<name>.config` the way a credential's and a
landing's options already are. `inputs` is then derived from those arguments and never
authored, so no positional convention decides which reference is the subject of the
transformation. See
[ADR-0078](adr/0078-a-mechanism-is-published-in-a-menu-and-names-its-own-arguments.md).

`age` publishes `age-encrypt`, whose `config.material` names the artifact to seal and
whose `config.recipients` names a materialized recipient file — a group's `recipients.txt`
or `authorized_keys`, handed to `rage -R` — or a single `age` credential. Age accepts what
age accepts, and the plugin does not ask another plugin's `export` what a recipient looks
like: that would require knowing all three export vocabularies, which are convention and
deliberately unlike each other. An unusable recipient file fails at `apply`, from `rage`,
rather than at evaluation.

Its verbs, as a worked example of a mechanism's shape:

| Verb | Answer |
|---|---|
| `plan` | Never destructive: sealing overwrites nothing, it mints a generation. |
| `apply` | Requires `vault-unlocked`. Seals, and commits only if `proof` passes. |
| `probe` | Requires nothing. Compares recorded input generations; no crypto, no vault. |
| `proof` | Requires `vault-unlocked`. Decrypts and compares against the material it claims, preferring the cheapest openable recipient — vault-resident over a token, since a touch on every `apply` is a feature people work around — and naming which it used. |
| `export` | The recipient list and the material's fingerprint: public facts about a `secret` artifact. |
| `recover` | The `rage -d -i … \| gpg --import` steps, rendering recipients as literal age strings rather than credential names, since a credential name means nothing with cryptid gone. |

One refusal is core's and lives in the schema: a recipient set containing nothing the
operator can open — every member `host-resident` — is refused at evaluation. It seals a
private key nobody can open and leaves `proof` with nothing to do, and the case it would
serve is sealing to foreign material, which is a non-goal.

`pgp` publishes `pgp-revoke` (ADR-0080), whose single `config.material` names the
certification primary the certificate revokes — always a `pgp` credential directly, unlike
`age-encrypt`'s generic references, since a revocation certificate names exactly one key
and there is nothing else it could mean. This moved revocation out of the primary's own
public box and into its own mechanism because the two have different currency: a
credential's own certificate is only ever the *current* one, but a revocation certificate
pre-generated once and never re-signed would go stale the moment the key it names rotates
— an output that revokes on demand, at any later `apply`, is what keeps it honest.

Its verbs, alongside `age-encrypt`'s:

| Verb | Answer |
|---|---|
| `plan` | Never destructive: revoking mints a generation only when `material` has moved on from the one already revoked. |
| `apply` | Requires `vault-unlocked` — `sq key revoke` needs `material`'s secret key. Proves the certificate before it commits. |
| `probe` | Requires nothing. Compares the recorded input generation against `material`'s current one; no crypto, no vault. |
| `proof` | Requires nothing. Inspects the certificate and compares its fingerprint against `material`'s own certificate — both public, so this stays touchless, unlike `age-encrypt`'s `proof`. |
| `export` | `material`'s declared name and its certificate's fingerprint — never the certificate's own bytes, which is exactly what an attacker wants. |
| `recover` | The `gpg --import` step that publishes the certificate, naming the permanent, monotonic retirement that follows. |

### What a verb is called about

A verb's target is any declared name core can resolve: a credential, a group, or an output.
Credentials resolve through their `type`; a group resolves through `materializedBy`,
derived by the evaluator from the one type its members share and never written down by the
operator ([ADR-0042](adr/0042-any-declared-artifact-is-a-verb-target.md)). An output
resolves through `mechanism` — its own `type` is the artifact it transforms, carried for
path derivation only ([ADR-0023](adr/0023-artifact-paths-are-derived-not-declared.md)), and
is never what core dispatches to. No mechanism plugin ships yet, so an output is
dispatchable in the same sense a `pgp` credential was before the first `pgp` plugin
existed: the wiring holds, waiting for the first plugin to exercise it.

A group is an ordinary target, not a second kind of thing: `apply` materializes it, `probe`
reports whether the file on disk still matches the members, `proof` round-trips it,
`recover` explains what the file is to a person holding a shell. Core never parses the
file — its format is the plugin's, the same way a credential's filenames are.

### What `probe` answers

`probe` answers twice, because it has two audiences. `observed` is the plugin's own
vocabulary — whatever detail that credential type finds worth reporting, which for PGP is
key flags, user IDs, and which generations exist on each side of the vault boundary.
`facts` is the shared set core diffs, and it is exactly one field: `exists`.

The split follows the schema's, and so does the shrinking. `verify` is a three-way diff
that has to work for every plugin, so core may only judge fields it declared itself — the
flat shared base — while everything under a credential's `config` is judged by the plugin
that owns it ([ADR-0038](adr/0038-judgment-follows-scope.md)). `algorithm` and `expiry`
both moved there, taking their checks with them: a plugin that wants an opinion about
either returns it as a `Finding`, the channel
[ADR-0036](adr/0036-verify-severity-is-an-operator-setting-not-a-property-of-a-finding.md)
already requires. `exists` stays core's because the artifact's `class` and path are core's.
Everything else a plugin knows stays in `observed`, where it is `explain`'s material rather
than something core is tempted to reason about.

Normalizing is the plugin's job, not core's. `sq` reports an expiry as prose with a
parenthetical duration after it; teaching core to read one tool's prose would make core
know about that tool. The plugin hands over an instant.

**`exists` is a tri-state, not a bool, and `false` may never stand in for "the vault is
shut."** Most targets have a public half that reads regardless of vault state, so `probe`
answers `exists` from that and the vault being shut changes nothing. A target with no
public half at all — a device secret, a device's materialization — has nothing to read
with the vault shut, and reports `exists: null` rather than guessing `false`: "unknown" and
"missing" are different facts, and only one of them is a `verify` PROBLEM
(`verify.declared_exists`). This is `probe`'s own shape of `plan`'s "never understate" —
not the same rule, since `probe` reports state rather than proposing work, but the same
failure it guards against: a perfectly healthy target reading as broken because this run
happened to be unable to look.

### Interface style

Constraint: language-agnostic, subprocess-based, **JSON on stdin/stdout**. This lets the
legacy shell scripts become plugin implementations almost unchanged — a real migration
advantage — and it lets a plugin be written in whatever its underlying tool is most
pleasant to drive from. The encoding has to be the boring universal one for that freedom
to be real: JSON is a one-liner from shell (`jq`), Python, C++, and Nix alike, and `oct`
already emits it. See [ADR-0021](adr/0021-plugin-wire-format-is-json-on-stdio.md).

Language-agnosticism binds third-party plugins. Cryptid's own core and every first-party
plugin are Python, standard library only, because
[principles.md](principles.md)'s legibility invariant asks whether the implementation can
be *read on the recovery medium it ships on* — which a compiled binary cannot be. See
[ADR-0020](adr/0020-core-and-first-party-plugins-are-python.md).

### How core calls one

A plugin is one executable per credential type, named `cryptid-plugin-<type>` and found by
an ordinary `$PATH` lookup — derived from the type the schema already commits to, so a
plugin that composes into the `type` enum is a plugin core knows how to call. The verb is
`argv[1]`, where it is legible in `ps` and is not a secret. Everything else is one JSON
object on stdin: the resolved target and its attributes, **the whole evaluated manifest**,
the app home's paths, `private/` as `null` rather than a path when the vault is closed, and
`promised`, a list of artifact names that preceding targets in the same batch plan to
produce. The answer is one JSON object on stdout.

`plan` treats a promised artifact as available even when it is not on disk yet. The name is
an availability assertion, not invented content: the plugin must conservatively report the
action and exact requirements without reading bytes that do not exist. If it cannot do that
without guessing about destruction, it refuses the batch. `apply` receives no promises and
reads the committed output normally.

The manifest travels in full rather than the target's own attributes alone, because a
plugin's work routinely reaches past its own credential: `certifiedBy` names another
credential, a group's members are elsewhere, and a plugin asked to materialize a group has
to read all of them. The schema's top level is core's vocabulary alone — no plugin
contributes a block to it ([ADR-0039](adr/0039-identity-is-a-core-entity-and-a-selector.md))
— so this is no longer core handing over keys it cannot attribute, but core declining to
predict which declared artifacts a plugin will need. This costs nothing in confidentiality — the manifest is public by design, being
fingerprints, public keys, and structure — and it is a widening of what a plugin may read
about the *schema*, never about the vault.

Secret material is never in that object. Each delivered secret is written into a pipe and
named in the request by the *descriptor number* the child inherits, so the material exists
in the plugin's address space and nowhere a process listing or a filesystem could reach.

The shapes of `requires:` and of what `plan` returns are v0 and expected to move: ADR-0021
settled the encoding and deliberately left the shapes to be discovered against real
plugins. The first real plugin left them alone — a certify-only PGP primary needs
`vault-unlocked` and declares one generative action, which the existing shapes say exactly
— and taught the manifest-delivery point above instead. The transport, the verb set, and
the descriptor delivery are the parts meant to hold still.

## Backend verb contract

A backend's verb set is distinct from a plugin's — it produces no artifact and isn't
credential- or mechanism-shaped:

```
init    — create a new container
open    — make private/ available
close   — tear down, flush, ensure nothing is left decrypted
status  — is it open? where? what backend?
rekey   — change the unlock passphrase without touching contents
```

Every backend implementation shares this exact set — there is no per-backend variation
in verbs, only in what happens underneath them. `destroy` isn't part of this interface:
deleting `vault.img`/`vault.age` is an operation on a file, not on the vault
abstraction.

Unlike a plugin, a backend is **not** a subprocess: it runs inside core, because handing
the unlock passphrase across a process boundary is the one thing this interface most needs
to avoid. See [ADR-0027](adr/0027-a-vault-backend-runs-inside-core-not-as-a-subprocess.md),
which also names the cost — a third-party backend isn't possible without patching core.

### `vault.provider`'s shape

`vault.provider` is a string, but its valid values are not a fixed list cryptid core
hardcodes forever. They're derived from whichever backend modules a given cryptid build
was composed with — the same schema-of-schemas pattern
[ADR-0012](adr/0012-schema-is-a-nix-module-system-with-a-shared-base.md) already uses for
plugins: a build wiring in only LUKS has a `vault.provider` enum of exactly `["luks"]`; a
build wiring in both LUKS and the age-tarball backend has `["luks" "age-tarball"]`.
Adding a third backend later means writing a new backend module, not editing a hardcoded
enum. This is a closed, build-time-composed set deliberately — not a runtime lookup
against whatever happens to be on `$PATH`. See
[ADR-0016](adr/0016-vault-provider-enum-derived-from-build-composition.md).

### The plugin set composes the `type` enum

The same mechanism applies one level up. Each plugin is its own Nix package with its own
dependency closure, so the set of plugins a given cryptid build was composed with is known
at build time — and that set derives the valid values of a credential's `type`. A build
wiring in only `pgp` admits `type = "pgp"` and nothing else.

This makes "a credential references an unknown plugin" structurally unrepresentable rather
than a check core performs: an undeclared `type` isn't a value the enum admits, so the
module system refuses it without cryptid writing any validation for it. Plugins are
runtime dependencies in the ordinary packaging sense; the *set* of them is closed at build
time. See [ADR-0022](adr/0022-composed-plugin-set-derives-the-type-enum.md).

## Interaction requirements: the differentiating feature

The stated goal is not to *eliminate* interaction — hardware tokens require touch by
design — but to **minimize and make it predictable**. This is architectural, not
incidental.

Every plugin verb — not every plugin — declares its requirements up front:

```
requires:
  - vault-unlocked
  - card-present: yubikey-primary
  - pin: yubikey-primary.openpgp.admin
  - touch: 2
```

Declared per verb, because a credential plugin's `probe` (read-only) and `apply`
(mint/rotate) have genuinely different requirements — a `probe` that claimed to need a
touch would make `verify`'s "cheap, automatic, touchless" invariant false for any plugin
that got this wrong.

Per verb is still one level too coarse on its own, which `ssh` found: a group's `plan`,
`apply`, and `probe` read public halves only, while its `proof` signs and therefore needs
the open vault — but only for a *group* target, not for a lone unminted one. Declaring the
union over-declares (a `proof` that always claims `vault-unlocked` makes the cheap case
prompt for nothing); declaring the minimum under-declares, and the precheck passing before a
mid-invocation failure is "fail before any mutation" being false. So the declaration splits
by audience:

- **`describe`'s per-verb block is a ceiling** — the most that verb could need over any
  target. Core prechecks capability against it before it has resolved a target, and the
  conformance harness reads it to decide which tier a verb is eligible for.
- **`plan`'s block is binding** — computed against resolved targets, and what core actually
  budgets, prompts for, and expects `apply` to spend. `plan` already reports `requires:` and
  already receives the resolved target, so this names which answer is authoritative for
  which question rather than adding a verb.

A plugin reached without its declared requirements met **raises**; it does not answer
`not-applicable`. The tri-state is for facts about a target, and with the requirement
declared and prechecked, arriving in that state is a core bug rather than something true
about the target. See
[ADR-0049](adr/0049-requires-is-a-ceiling-in-describe-and-binding-in-plan.md).

`requires:` is a manifest of totals, never a sequencing spec. A plugin declares *how
much* it needs, not *when* during its own execution it needs it, and has no visibility
into what else is in a given invocation — so it cannot meaningfully declare
cross-plugin order anyway. Cryptid core computes touch ordering and batched announcement
("touch 3 of 7") from the union of `requires:` across a resolved multi-target
invocation.

A multi-target invocation can then:

0. order the invocation by (device, applet), grouping every target on one applet together
   before moving to the next — `age-plugin-yubikey`'s `--pin-policy once` cache is cleared by
   switching applets on the same token, so an interleaved run would re-prompt mid-drumbeat
   through no plugin's fault. This is scheduling rather than policy: it changes the order and
   never what runs. Where ordering cannot save the cache, core caches the resolved PIN and
   hands it onward exactly as it would a value read from a provisioned applet's device secret
   ([ADR-0068](adr/0068-card-present-is-a-serial-assertion-and-core-orders-by-applet.md)).
1. compute the union of requirements across every resolved target
2. **fail before any mutation** if something is missing — wrong card inserted, vault
   unavailable
3. prompt once for everything: passphrase, PINs
4. hold credentials for the session, then discard them
5. batch and *announce* interactions: `one PIN prompt, then touch 3 of 7`

A requirement core does not yet know how to satisfy fails the precheck rather than being
passed over: "fail before any mutation" has to mean failing on the requirement core cannot
check, not only on the one it can.

**`card-present: <device>` is a serial assertion.** It names a device record, and a device
record's distinguishing fact is its `serial`, so satisfying it means the token in the reader
reports *that* serial rather than that some token is in some reader. The failure this closes
is the quietest one available: a wrong-token `apply` lands a credential where the operator
will never look for it, and a wrong-token `probe` reports a healthy credential as missing.
The check is cheap, touchless, and needs nothing new. See
[ADR-0068](adr/0068-card-present-is-a-serial-assertion-and-core-orders-by-applet.md).

A read-only verb never prompts to satisfy a requirement it could not meet. `probe` on an
applet cryptid does not provision may need a PIN cryptid does not hold; it answers
`exists: null` rather than prompting, because `verify` must stay promptless as well as
touchless, and "unable to look" is not "missing".

This converts "twenty scattered prompts you cannot anticipate" into "one unlock and a
predictable drumbeat of touches." It is the single largest UX improvement over the legacy
scripts, and it is only possible because requirements are *declared* rather than
discovered by running the operation.

A PIN prompt is an interaction of the same kind as a touch — predictable, declarable, worth
announcing — and differs only in being satisfiable from stored material when there is any.
So `requires:` gains no term for *when* it is asked for: the device's `provision`
declaration decides how a PIN is satisfied, and core resolves that during the same precheck
that already fails before any mutation. An unprovisioned applet's PINs join the
announcement rather than surprising the operator mid-run. See
[ADR-0054](adr/0054-applet-provisioning-is-declared-by-presence.md).

What the requirement *says* is `<device secret>.<role>` — the name the evaluator derived
for that applet's device secret, plus the role in it, as in
`pin: yubikey-primary.openpgp.admin`. A bare `admin` names nothing in particular: two
tokens that
both provision an admin PIN would union into one budget line and one cached value handed to
both. Core matches everything but the last segment against the `deviceSecrets` namespace
exactly, so it never parses a device or applet name out of the string, and the applet
vocabulary stays the device plugin's.

There are two PIN kinds, because a plugin can want two different things and nothing on disk
distinguishes them. `pin:` is **the value in force** — the artifact's current generation if
the applet is provisioned, the declared producer if it is not, a prompt if cryptid does not
provision that applet at all. `new-pin:` is **a fresh value from the declared producer**,
which is what provisioning writes and what a rotation changes to. Re-provisioning a drifted
applet mints over a secret that already exists, and a rotation needs the old value and the
new one at the same time, so "produce it only if nothing is stored" is not a rule that
survives either. See
[ADR-0060](adr/0060-a-pin-requirement-names-a-device-secret-and-a-role.md).

### PIN delivery

PINs are passed to a plugin via file descriptor, the primary mechanism — this avoids
ever writing a PIN to any filesystem, including tmpfs. A documented tmpfs fallback covers
a tool that can't accept fd input. No agent process: a long-lived thing holding secrets
in memory outlives the operation it was needed for and is exactly the kind of state
[state.md](state.md)'s "tool state is derived and disposable" invariant rules out.

What a plugin does with a PIN once it has it — an environment variable, the underlying
tool's own argument convention, anything else — is the plugin's own business. Cryptid's
only obligation is reliable delivery to the plugin process.

**The descriptor is also the general answer to a tool that insists on a path**, secret
material or not. `ssh-keygen -Y verify` takes its allowed-signers list and the signature as
paths and offers no stdin form for either; `plugin_ssh` writes both into pipes and passes
`/dev/fd/<n>`, which the tool accepts. Reach for this before reaching for a temporary file:
it is what keeps [the no-filesystem rule](#where-the-plaintext-goes) meaningful, since
otherwise the first tool that demands a path becomes the precedent that erodes it. A
`selftest` check is the right place to notice the day a tool stops accepting `/dev/fd`, and
`ssh.sign-verify` is that check for this one.

For hardware-tier operations, the PIN, PUK, or management key being delivered here is
usually a [device secret](#device-secrets) resolved from the open vault, not something
freshly typed by the operator — see that section for where the material actually comes
from. Where it *is* freshly typed, because the applet is one cryptid does not provision,
delivery is identical: cached in memory for the duration of one invocation, keyed by device,
applet, and PIN role, handed onward by descriptor, and discarded at exit. No agent and no
persistence, whatever the provenance.

**A secret is delivered under the name of the requirement that asked for it**, spelled
`kind:value` — `pin:yubikey-primary.openpgp.admin`. A plugin looks its own material up in
the request's `secrets` map by the same string it wrote in `requires:`, so there is no
naming convention between core and a plugin to keep in step, and the PIN in force during a
rotation does not collide with the one replacing it. A plugin is handed only what its own
`plan` declared: the session holds every secret the invocation needs, and a target has no
business seeing what another target asked for.

### Partial failure

A plugin verb call is atomic from cryptid core's point of view: it either succeeds or
fails, full stop. Core does not track partial-touch state within a call — if touch 5 of
7 times out inside one invocation, that invocation failed; there is no resumption from
touch 5. Any internal retry (e.g. "wrong PIN, try again") is the plugin's own
prerogative, invisible to core. Nothing new needs designing beyond stating this
explicitly: because irreversible operations commit atomically
([ADR-0011](adr/0011-irreversible-operations-commit-atomically.md)) and `plan` always
recomputes from current state, re-running a multi-target invocation after a failure
naturally skips already-committed work — that's a consequence of the existing
atomic-commit invariant, not new recovery machinery.

## Proof's plugin contract

See [artifact-model.md](artifact-model.md#proof) for what `proof` means and why it's a
distinct operation from `verify`. Its plugin-facing contract:

- A plugin's `proof` implementation proves **one target** and answers `proved`, `failed`,
  or `not-applicable`, each with a reason. `not-applicable` is a real answer about that
  target, not a failure and not silence: `pgp` answers it for a lone certify-only primary,
  `age` answers it for a group of signing keys. It means *there is nothing about this target
  to prove*, permanently — never "ask me again with the vault open", which is a requirement
  core failed to satisfy and is raised rather than answered
  ([ADR-0049](adr/0049-requires-is-a-ceiling-in-describe-and-binding-in-plan.md)).
- Which proof runs is the **recipe's**, not the plugin's, wherever the target has one.
- **Cryptid core walks the composition graph**, calling `proof` per node and aggregating
  results — proving `my-host` means core calls `proof` on its declared children first,
  then on whatever merges consume them. A plugin never recurses into a subtree itself.
- A target may be a group, and for some plugins that is the only target worth proving. Age's
  round trip is irreducibly a set operation: encrypt to the merged recipients, decrypt with
  each member's identity. The plugin reads the members out of the manifest it already
  receives in full. What a plugin must not do is *traverse* — reading a group's declared
  members is not recursion, and core still decides what gets proved and in what order.

An earlier version of this section said a plugin "knows nothing about composition, merges,
or groups." That conflated two things. Not recursing is the real rule and it stands; never
seeing a set is neither implementable nor what anyone wanted.

### Where the plaintext goes

A round trip needs something to round-trip. It is freshly drawn random bytes per
invocation, never a fixed payload — a constant makes a passing proof forgeable by a stale
ciphertext lying around, and randomness costs nothing. It lives in the plugin's address
space and reaches the tool through pipes. **A proof that needs the filesystem is usually a
proof implemented wrong**, and `age` needs none. The documented exception is a tool that
insists on a home directory of its own, which gets a tmpfs the same way
[PIN delivery](#pin-delivery) does, removed on the way out either way.
[ADR-0011](adr/0011-irreversible-operations-commit-atomically.md)'s zero-trace rule covers
the payload as much as the material: a failed proof leaves nothing behind.

A tool that insists on a *path* for public material — an allowed-signers list, a signature —
is not an exception to this and does not earn a temporary file. It gets a pipe and
`/dev/fd/<n>`, the [same mechanism](#pin-delivery) secret delivery already uses.

### Touch-budget accounting

A plugin proof-gates its own irreversible `apply`
([ADR-0044](adr/0044-a-plugin-proof-gates-its-own-irreversible-apply.md)), so proof is not a
step core schedules and its touches are not core's to add. The plugin's `plan` counts them
inside its own `requires:`, along with everything else that `apply` will spend. A standalone
`cryptid proof <target>` invocation is budgeted the ordinary way, from the `requires:` its
own `plan` reports.

## Multi-target invocation

`plan`, `apply`, and `proof` accept more than one explicit named target in a single
call, batching interaction across all of them exactly as the single-target case
already would:

```
cryptid plan alice/card-sign alice/builder-sign alice/laptop-age
cryptid apply alice/card-sign alice/builder-sign alice/laptop-age
cryptid proof may-decrypt-my-files
```

`proof` takes no `--yes`: confirmation exists to gate irreversibility, and proof produces
nothing. It does open the vault, because an age identity is secret, so unlike `verify` it may
prompt. It exits non-zero if any target answered `failed`; `not-applicable` is not a failure.

### The downstream closure

`plan` also reports work the operator did not name. Rotating a group member leaves that
group's materialization stale, so `plan` walks the declared edges downstream of every named
target and includes any step whose inputs can all be read again; `apply` then does what
`plan` printed. Nothing generative ever enters the closure, so a cascaded step cannot mint,
cannot consume entropy, cannot spend a touch, and cannot prompt
([ADR-0045](adr/0045-apply-re-derives-the-downstream-closure.md)).

This is not the query language "exact declared names only" refuses. The edges are declared,
the walk is deterministic, the extra names are printed before anything runs, and none of them
is a name the schema had not already connected to one the operator typed.

This is cryptid's entire answer to what the legacy scripts called a batch operation
(`extend-keys`: unlock once, run one operation across a known set of targets, batch the
touches) — it needs no declared filter language, because the common case is a specific
named target or a known subset, not an open-ended query.

**Deliberately not designed:** a schema-declared "workflow" concept (`rotate: all
credentials where type == age and exposure != offline`), and any property-based filter
language in core. Property-based bulk selection is rare enough, and the schema is
already Nix, that it's better served by an external script querying the schema directly
and calling cryptid with the resulting explicit name list — the same posture
[state.md](state.md) already gives `export`. Targets in a multi-target invocation are
exact declared names only; pattern/glob matching is deferred, not designed — adding it
later is a pure pre-processing step (resolve a pattern to a name list before `plan`
ever sees it) that doesn't touch the `plan`/`apply`/`proof` contract, so there's no cost
to leaving it out now.

The "porcelain vs. plumbing" distinction from the legacy scripts still applies, but one
level down: *within* a plugin's own implementation, reusing common internal scripts is
that plugin's concern. It is not a distinction cryptid's own command surface makes —
there is no separate workflow layer above `plan`/`apply`/`proof`.

## Plan / apply

Given that operations are destructive, irreversible, and involve hardware, a dry run is
not a nicety:

```
cryptid plan alice/laptop-age alice/laptop-age-bg
cryptid apply alice/laptop-age alice/laptop-age-bg
```

An action in `plan`'s answer carries its **output disposition** alongside its `commands`,
and core renders it — a captured stdout prints as a redirect, the same way `shlex.join`
already renders the argv.
[ADR-0031](adr/0031-printed-commands-come-from-the-plugin-not-from-core.md) guarantees the
printed argv and the performed argv cannot drift, and an operation is argv plus what happens
to its output: `ssh-keygen -y` prints the public line on stdout and has no `-o`, so `apply`
captures and writes while a naive `plan` would print a command that, run by a person, prints
to their terminal and produces nothing. The audience for a printed sequence is someone
reconstructing the work without cryptid, so a sequence they cannot run has quietly stopped
being a recovery aid. An action whose only purpose is to move or remove what a tool produced
— `ssh-keygen` writes `<f>` and `<f>.pub` into one directory with no flag to separate them,
so minting drops a public key inside the vault and the plugin removes it — is this same
disposition made explicit, not an anomaly. See
[ADR-0051](adr/0051-an-action-is-argv-plus-its-output-disposition.md).

`plan` output is the natural place to separate routine work from consequential work. The
line to draw it on is what each step consumes, not any category the artifact belongs to:
a step whose inputs are all re-readable is a rebuild and lists as routine, while a step
consuming entropy, a hardware touch, or a decision produces something that can never be
reproduced and is called out as consequential and requiring confirmation. A step's
`requires:` block already states this, so `plan` reads it off rather than consulting a
separate classification — see
[ADR-0034](adr/0034-artifacts-are-outputs-with-declared-inputs.md).
