# Applet provisioning is declared by presence, and PIN provenance follows from it

A token is not necessarily cryptid's. An operator may want cryptid to provision the OpenPGP
applet while PIV holds credentials issued by an employer, or may want nothing provisioned
at all and merely to name an existing FIDO2 key. Those are ordinary situations, and a model
in which cryptid either owns a token or ignores it serves none of them.

Provisioning is therefore declared **per applet**, and declared by presence:

```nix
devices.yubikey-primary = {
  serial = "...";
  provision.openpgp = { /* settings */ };
};
```

A declared applet is one cryptid provisions: it sets the PINs, PUK, retry counters, and
policies, which means it minted that material and holds it as a device secret. An applet
that is absent from `provision` is one cryptid does not provision, does not reset, and
holds no secrets for.

Omission is the signal, so there is no `false` to write. This matches how the rest of the
schema behaves — an undeclared SSH key is not an SSH key declared off — and it keeps
[ADR-0005](../.old/adr/0005-no-protocol-level-defaults.md) intact, since the settings *inside* the
declaration still carry no defaults and must be stated. `provision.<applet>` rather than
`applets.<applet>` because the word whose omission is load-bearing should be the word that
reads as an instruction: nobody declares `provision.piv` "for completeness", whereas
describing a token's applets invites exactly that, and on this code path the cost of a
declaration made for tidiness is a reset.

An empty declaration is refused at evaluation, naming the fields that want values. It means
the operator asked for provisioning without saying what to provision, and on the path that
resets applets, guessing at intent is the wrong instinct.

## PIN provenance follows; it is not declared twice

Whether cryptid holds an applet's PINs is not a separate choice. If it provisioned the
applet it minted them and has them; if it did not, it does not. Declaring both invites them
to disagree.

So: for a provisioned applet, PINs are resolved from the open vault and delivered by
descriptor, and a pinentry prompt is a **failure** — the material was supposed to be there,
and a prompt means either a bug or a token that is not the one the inventory names. For an
unprovisioned applet, every PIN is an operator interaction, obtained interactively and then
delivered onward by descriptor exactly as a vault-resolved one is. Provenance changes
nothing about handling after the moment of acquisition: cached in memory for the duration of
one invocation, keyed by device, applet, and PIN role, discarded at exit. No agent, no
persistence, no reuse across invocations, per [state.md](../.old/state.md)'s disposable-state
rule.

## Landing a credential is orthogonal to provisioning the applet

`apply` on a credential targeting an unprovisioned applet is **legal**. Cryptid writes the
slot and prompts for the PIN; it does not touch PINs, PUKs, retry counters, or resets. The
operator who keeps their own PIV PINs can still land an age key in a slot.

This is a stronger form of [plugins.md](../plugins.md)'s warning that a device plugin must
not become a hub: the device plugin's provisioning story and the credential plugins'
landing stories are independent axes, and the only thing coupling them — PIN provenance —
is resolved in core's precheck rather than in either plugin.

## A PIN prompt is an interaction, and is announced like one

The interaction model already computes the union of `requires:` across resolved targets and
announces what an invocation will spend before it spends anything — "touch 3 of 7". An
unprovisioned applet's `pin:` requirement is an operator interaction of the same kind:
predictable, declarable, and worth announcing. It differs from touch only in being
satisfiable from stored material when there is any.

`requires:` gains no new term. `pin: admin` remains the requirement; the device's
`provision` declaration decides how it is satisfied; core resolves that during the precheck
that already fails before any mutation, and an unprovisioned applet's PINs join the
announcement. Splitting interaction accounting across two vocabularies would defeat the
point of having one.

**Considered:** a `management = "cryptid" | "foreign"` enum per applet. Rejected — it
conflated *who provisions* with *who holds the PINs*, and the second is derivable from the
first. The enum's only advantage was room for a third answer, which is speculative; a
declaration that grows settings widens from `provision.openpgp = { ... }` without a
migration anyway.

**Considered:** a free-form string passed through to the provisioning tool as an escape
hatch. Rejected for now: it makes `plan` a liar on the one code path whose failure mode is
a bricked token — announcing "provision the OpenPGP applet" while executing arguments
cryptid has no model of. Recorded as a deferred extension point, whose condition is that
the literal arguments appear verbatim in `plan`'s output before the operator agrees.
