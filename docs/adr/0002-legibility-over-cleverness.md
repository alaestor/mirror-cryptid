# Legibility over cleverness, with mandatory plain-language docs for unavoidable complexity

Cryptid's underlying behaviour functions as a reference the same way the legacy
scripts did, which only works if the implementation itself stays readable by a
novice. We chose legibility as the tie-breaker over abstraction, indirection, or
generality whenever they conflict, and named the invariant "cleverness" rather than
"elegance" — simplicity is its own form of elegance, not the thing being traded
away. Where complexity is genuinely unavoidable (not merely convenient), the
implementation must carry plain-language documentation explaining it to a novice
reader, rather than relying on the code being self-evident. The alternative —
allowing well-abstracted-but-opaque code wherever it's technically superior — is
a failure mode that contributes as an implied form of lock-in.
