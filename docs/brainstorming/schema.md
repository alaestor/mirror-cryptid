# Schema

The declaration language. **Schema UX is a first-class concern** — the shape of the
declaration will drive the shape of everything downstream, so this doc is expected to push
back on the other docs rather than merely implement them.

## Surface

**Owns:** concrete syntax, attribute vocabulary, defaults, validation, and the ergonomics
of declaring things.

**Defers:** what the constructs *mean* → [artifact-model.md](artifact-model.md). Policy
about which credentials should be declared → [protocol.md](protocol.md).

---

## Design driver: the UX test

Every syntax proposal is judged against one question:

> What does it take to add a signing subkey for a new host?

If that is not obviously four or five lines, the syntax is wrong. Second test: *can the
operator read the whole declaration aloud and have it describe their security posture
accurately?* The schema is documentation that happens to execute — arguably its primary
value, since the legacy system's real failure was that the protocol lived in a prose
document that could silently drift from the scripts.

## Sketch

Nix attribute sets, since Nix is already the configuration layer. Illustrative only.

```nix
{
  identity.alice = {
    userids = [ "Alice Adams <alice@example.org>" ];
    primary = {
      type = "pgp";
      exposure = "offline";
      expiry = "13mo";
    };
  };

  credentials = {
    "alice/card-sign" = {
      type = "pgp";
      purpose = "signing";
      exposure = "hardware";
      device = "yubikey-primary";
      expiry = "13mo";
    };

    "alice/builder-sign" = {
      type = "pgp";
      purpose = "signing";
      exposure = "host-resident";
      host = "builder";
      expiry = "3mo";
    };

    "alice/laptop-age" = {
      type = "age";
      purpose = "encryption";
      exposure = "hardware";
      device = "yubikey-primary";
      recovery = "alice/laptop-age-bg";   # explicit link, not implicit creation
    };
  };

  groups = {
    "signs-on-my-behalf" = {
      members = [ "alice/card-sign" "alice/builder-sign" ];
      output = "public/keyring/signers.asc";
    };

    "may-decrypt-my-files" = {
      members = [ "alice/laptop-age" ];   # break-glass joins implicitly
      output = "public/merged-age/recipients.txt";
      policy.max-exposure = "hardware";     # rejects host-resident members
      policy.mutually-encryptable = true;   # see "algorithm compatibility" below
    };
  };

  outputs = {
    "paper-primary" = {
      mechanism = "paperkey";
      input = "alice.primary";
      class = "secret";
    };
    "qr-paper-primary" = {
      mechanism = "qrencode";
      input = "paper-primary";
      class = "secret";
    };
  };
}
```

## Attribute vocabulary

### Credential

| Attribute | Notes |
|---|---|
| `type` | Selects the plugin: `pgp`, `age`, `ssh`. Required. |
| `purpose` | Capability, not mechanism: `signing`, `encryption`, `authentication`, `certification`. |
| `exposure` | `offline` \| `hardware` \| `host-resident`. See [threat-model.md](threat-model.md#exposure-tier). |
| `device` / `host` | Where it lives. **OPEN:** one attribute or two? |
| `expiry` | Duration, or `never`. |
| `recovery` | `none` \| `breakglass` \| `offline-primary`. Drives co-outputs. |
| `class` | Usually inferred from `exposure`; overridable. |

### Group

| Attribute | Notes |
|---|---|
| `members` | Credential names. Implicit members (break-glass) join automatically. |
| `output` | Path of the materialization artifact. |
| `policy` | Constraints checked at eval and at verify. |

### Output / mechanism

| Attribute | Notes |
|---|---|
| `mechanism` | The transformation: `qrencode`, `paperkey`, `merge`, `export-cert`. |
| `input` / `inputs` | Artifact references. |
| `class` | `secret` or `public`. Determines placement, and is verified. |

## Algorithm compatibility

Credentials must record their **concrete algorithm / recipient type**, not merely their
purpose. This is not bookkeeping — it is load-bearing, and there is a live example.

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
encrypted to a set that cannot actually be decrypted by all of it.

This is the strongest available argument for the group construct. The gap has existed
silently for some time precisely because nothing was in a position to notice it.

## Validation

Nix's real value here is **not codegen** — it is evaluation-time validation and closure
pinning. The schema should refuse to evaluate when:

- a credential references an unknown plugin or an unsupported purpose for that plugin
- a group policy is violated by a declared member
- a `secret`-class artifact is placed in the public subtree
- a mechanism's input doesn't exist, or the dependency graph has a cycle
- a credential requiring hardware names a device that isn't declared
- a group requires mutual encryptability and its members' algorithms are incompatible

Catching these at eval — before touching hardware — is most of the point.

## Open questions

- **OPEN: is `identity` a real dimension?** If there is exactly one operator identity, an
  identity layer is ceremony. If personal/work identities are both in scope, it is
  load-bearing. Decide before the naming convention hardens; the answer changes every
  credential name in the system.
- **OPEN: `device` vs `host`.** Both answer "where does this live," but a YubiKey is
  enumerable by serial while a host is a name in a config. One attribute with a typed
  value, or two attributes?
- **RESOLVED: nothing is inferred.** An earlier draft leaned toward `recovery = "breakglass"`
  implicitly creating a second credential. [principles.md](principles.md) forbids it —
  convenient magic is precisely what the legibility invariant rules out, and a credential
  that exists without being visibly declared is unreadable state. **Declare both
  credentials explicitly and link them.** The co-output relationship in
  [artifact-model.md](artifact-model.md) still governs *creation*; it just doesn't get to
  conjure declarations. More verbose, and correct.
- **OPEN: are outputs a separate top-level block, or attributes on credentials?** A QR of
  the primary key is arguably a property of the primary key rather than a standalone
  entity. Separate block generalizes better; nested reads better.
- **OPEN: schema versioning.** The declaration will outlive several refactors of the
  implementation. Does it carry a version field, and is migration automated?
- **OPEN: where does the schema physically live?** In the flake (versioned in git,
  world-readable in the store) or inside the persistent partition (travels with the
  device, recoverable without the flake)? Arguably both — the flake as source of truth, a
  snapshot inside the partition for recovery. That snapshot is itself a derived artifact.
