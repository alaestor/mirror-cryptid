# Irreversible operations commit atomically: build in temp, proof-gate, then write

Minting or rotating a credential builds its output in a temporary area and only commits it
into the app home directory or vault after the plugin's `proof` step (where implemented)
succeeds; a failed proof leaves zero trace in state. We considered recording failed
attempts for audit purposes, but a partially-written generation would violate no-lock-in's
guarantee that a directory listing self-explains cryptid's state — a half-written
generation is not something a human could pick up and understand by reading the
filesystem. A hardware touch spent on a failed attempt is a real, unrecoverable cost, but
it's a logging/operator-audit concern, not app-home-directory state.
