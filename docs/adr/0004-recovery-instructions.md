---
status: accepted
---

# Recovery instructions do not require Cryptid

Cryptid regenerates `RECOVERY.md` after state changes. The document uses ordinary shell commands and a passphrase, never Cryptid commands or Nix evaluation. A recoverable app home must remain useful after the original installation is gone.
