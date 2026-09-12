---
status: accepted
---

# Filesystem generations commit atomically

Cryptid builds a filesystem artifact in staging and renames the completed generation into place only after its proof succeeds. A failed operation leaves no partial generation. Hardware operations cannot share that atomic boundary, so their plans report irreversible work before it begins.
