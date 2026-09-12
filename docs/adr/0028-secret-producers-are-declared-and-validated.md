---
status: accepted
---

# A device secret's producer is declared, and its output is validated

Some device secrets an operator wants to choose, and some are long random values nobody types from memory. Drawing that line inside cryptid, or shipping a fixed enum of generators, would be a policy choice that is not cryptid's to make, so the operator declares the producer as `prompt` or `command` with no default, and the plugin publishes the applet's own format constraint, such as a PIV PIN of 6 to 8 digits. A `command` producer is argv rather than a shell string, so it is visible verbatim before the operator agrees to anything, its stdout is read from a pipe and never from disk, and core runs it exactly once before any verb has mutated anything, because it has no output until it runs and can only run once.
