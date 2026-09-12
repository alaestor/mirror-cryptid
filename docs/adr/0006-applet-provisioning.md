---
status: accepted
---

# Provisioning is explicit, applet-scoped, and destructive

`provision.<applet>` means Cryptid may reset and configure that applet. Omitted applets are not provisioned or reset. Cryptid does not attempt per-field convergence because token firmware does not provide a reliable universal in-place update model. Credential landings remain independent, so Cryptid may place a credential on an unprovisioned applet after obtaining the required interaction from the operator.
