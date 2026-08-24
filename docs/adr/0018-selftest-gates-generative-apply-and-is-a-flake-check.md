# `selftest` gates every generative `apply` and is exposed as a Nix flake check

`cryptid selftest` exercises the pinned tool surface itself, not any real credential:
generate a throwaway key, sign, encrypt, decrypt, verify, and parse tool output against
synthetic material that's discarded immediately after. `apply` for any generative rule
requires a passing self-test before it proceeds, rather than trusting the operator to
run it after a nixpkgs bump. Each check reports pass, fail, or unreachable (reusing
`verify`'s existing vocabulary), with overall failure driven only by an actual fail — a
missing YubiKey is an operational condition, not a distinct CI-only mode, so `selftest`
runs the same set of checks everywhere and lets the environment decide what's reachable.
It's wired as a Nix flake check, so `nix flake check` is the CI and pin-review
integration point. **Considered:** leaving `selftest` a purely manual, ungated command.
Rejected — the entire stated motivation for self-test is catching a toolchain break
before it strands an in-progress rotation, and that only holds if the check is actually
in `apply`'s failure path rather than dependent on operator memory. **Considered:** a
separate CI-only command distinct from the hardware-capable one. Rejected — it would be
two things to remember and keep in sync where one, environment-aware command already
does the job.
