---
status: accepted
---

# Host material sealing is a mechanism the `age` plugin publishes

Re-encrypting private material for delivery to a host belongs to cryptid rather than to an external tool, because the operation needs the opened vault's `secret`-class material, and an external tool would need either direct vault access or raw private material handed to it. It is published as `age-encrypt`, named that way to avoid colliding with the vault backend's passphrase-change verb, and owned by the `age` plugin because the plugin that owns a format owns the operations on it. A sealed secret's ciphertext is randomized, so its currency is judged by its inputs' generations rather than by matching bytes.
