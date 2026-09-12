---
status: accepted
---

# Device secrets are per-applet vault artifacts owned by the device plugin

A token's PIN, PUK, and management key are not credentials, since nothing is authenticated or encrypted on anyone's behalf, and secret material cannot live in Nix source. Each is an artifact owned by the device plugin and produced by its provisioning step, which reuses cryptid's existing generations, atomic commit, and "missing means ask, not regenerate" rather than inventing a parallel subsystem. They are per applet rather than per token, because one artifact per token would vary silently with which applets are declared, and one applet's provisioning would rewrite material belonging to another applet cryptid was never told to touch.
