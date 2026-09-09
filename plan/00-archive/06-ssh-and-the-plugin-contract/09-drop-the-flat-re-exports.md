---
tags:
  - type/plan/task
  - scope/core
status: done
---

A `fix` commit, landable at any time and depending on nothing.

Each plugin package's `__init__.py` re-exports everything flat. That existed for
back-compat when `plugin_pgp.py` and `plugin_age.py` were split into packages
([[plan/00-archive/06-ssh-and-the-plugin-contract/01-split-the-plugin-files]]) and external callers
already said `plugin_pgp.mint_thing`. The migration is over, and `plugin_ssh` — which was
never a flat module and had no back-compat debt at all — inherited the convention by copying
`plugin_age`'s shape. That is the only reason a module and a function ever contended for the
name `plugin_ssh.sign`, breaking every test that patches `plugin_ssh.sign.round_trip`.

Drop the flat re-export from all three; `__init__.py` exports `main` and the package's
docstring. Callers say `plugin_pgp.mint.prospective(...)`, which is the module-attribute
convention 01 established anyway, and the packages stop pretending to be modules. The only
consumer is cryptid's own test suite — core reaches every plugin through `$PATH` and JSON,
never by import — so the churn is contained and the blast radius is visible.

# Tasks
- [x] `__init__.py` in all three packages exports `main` only
- [x] Test suites updated to reach through the owning submodule
- [x] `pythonImportsCheck` and the entry points still resolve; `nix build` each plugin
