---
status: accepted
---

# A credential is exactly one plugin's, and its options nest under `config`

Every plugin-contributed option nests under a single `config` block on the credential, leaving the shared base flat, because the bucket a field lands in follows from who consumes it rather than from whose vocabulary supplied its value. The key is the fixed word `config` rather than the plugin's own name, since a credential belongs to exactly one plugin and keying by name would make two plugin blocks on one credential expressible but invalid.
