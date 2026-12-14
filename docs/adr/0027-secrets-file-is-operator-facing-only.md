---
status: accepted
---

# The device secrets file is operator-facing, and cryptid never reads it back

The materialized `KEY=value` file is worth keeping, because an operator working a token without cryptid can read it with nothing installed (it is plain data, never shell code to `source` or `eval`). Cryptid resolves a device secret from the artifact instead, delivered by descriptor like every other secret, so the file has exactly one consumer and that consumer is a human. Making it load-bearing was rejected: sourcing it puts every PIN into an environment inherited by every child process, and a file that has to carry a warning about its own exposure cannot also be the source of truth.
