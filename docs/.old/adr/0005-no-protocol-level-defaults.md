# No protocol-level defaults for cadence, token identity, or algorithm choice

Rotation cadence, which physical token a hardware credential is bound to, and algorithm
choice (SSH key type, post-quantum or not) are all schema-declared per credential, with no
protocol-supplied default. We chose this deliberately, consistent with the anti-magic
invariant in `principles.md`: a sensible-seeming default is exactly the kind of implicit
behavior that erodes legibility, and an operator who hasn't decided a cadence hasn't
finished declaring the credential. The alternative — protocol-wide defaults an operator
could silently inherit — trades a small amount of schema verbosity for an invisible policy
decision nobody made on purpose.
