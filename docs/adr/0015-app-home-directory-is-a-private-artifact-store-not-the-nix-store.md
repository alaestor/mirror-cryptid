# App home directory is a private, versioned artifact store — not the Nix store

Every artifact cryptid manages, primary credential material and derived/composed
outputs like a merged `recipients.txt` alike, is versioned and stored under its owning
plugin's path in the app home directory, the same way a build system deposits realized
outputs into a store. We considered modeling this literally as Nix derivations —
plugins as packages, artifacts landing in `$out`, cryptid wiring the result into place —
and rejected it: the Nix store exists to make outputs reproducible, and credential
material is generative, irreversible, and can't be rebuilt on demand, the opposite
property. Secrets also have no business anywhere near `/nix/store`, even conceptually,
and an ephemeral host has no store to persist into regardless. The app home directory
instead serves as cryptid's own separate, non-Nix store: cryptid owns versioning
(generation number plus write-timestamp, committed atomically per
[ADR-0011](0011-irreversible-operations-commit-atomically.md)) and the class/type path
split; each plugin owns the specific artifact structure and filenames within its own
box.
