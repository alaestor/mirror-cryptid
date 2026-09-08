# A credential is exactly one plugin's, and that plugin's options nest under `config`

The shared credential base and each plugin's contribution merged into one flat attribute
set, so reading a declaration gave no way to tell which fields core acts on and which
belong to the plugin `type` selected. `expiry` sat beside `exposure` looking equally
universal while being neither. We are therefore nesting every plugin-contributed option
under a single `config` block on the credential, leaving the shared base flat, and keeping
`type` exactly as [ADR-0022](0022-composed-plugin-set-derives-the-type-enum.md) derives it.
The bucket a field lands in is decided by *who consumes it*, never by whose vocabulary its
value is drawn from.

The key is the fixed word `config` rather than the plugin's own name, and that choice is
the decision's substance. A credential is exactly one plugin's — the plural case is already
served by two credentials and a declared edge between them — so keying the block by plugin
name would make two plugin blocks on one credential *expressible but invalid*, buying an
assertion to forbid what the flat `type` made unrepresentable for free. A fixed key
conserves that property, and it lets every plugin read its own options from the same place
rather than each needing to know the block is named after itself. `config` is Nix module
syntax at the top of a module, so its three appearances here were each checked against the
evaluator before the name was adopted; all three resolve it as an ordinary option.

**Considered:** `options` and `settings` as the key. The first is module-system vocabulary
and would have a plugin declaring `options.options`; the second is taken by the top-level
`settings` block [ADR-0036](0036-verify-severity-is-an-operator-setting-not-a-property-of-a-finding.md)
introduced. **Considered:** dropping `type` and deriving it from which plugin block is
present, which is what keying by plugin name invites. Rejected because `type` is read
throughout the runtime — dispatch resolves an executable from it, and artifact paths are
built from it — and because the evaluator already synthesizes `type` onto groups and
outputs that never declared one, so the field's presence in the manifest was never in
question. Removing it from the declaration would have moved a fact from being stated to
being inferred, against
[ADR-0009](0009-composition-is-declared-not-inferred.md).
