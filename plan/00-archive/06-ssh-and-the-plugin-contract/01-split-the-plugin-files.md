---
tags:
  - type/plan/task
  - scope/core
status: done
blocked-by: []
---

Break `plugin_pgp.py` (41K) and `plugin_age.py` (38K) into packages of smaller modules,
so the third plugin is written beside a legible model rather than beside two walls of
text. Context economy is a first-class reason here: a previous multi-session
implementation run exhausted its context, and these two files are the likeliest cause.

> [!CAUTION]
> **Hoist nothing.** No code moves between the two plugins, and no shared module is
> created. The duplication between `pgp` and `age` is evidence
> [[plan/05-age-and-joint-operations]] deliberately preserved, and whether it warrants a
> shared library is a decision [[plan/00-archive/06-ssh-and-the-plugin-contract/04-grilling-what-ssh-breaks]]
> owes an ADR. Extracting it here would answer that question by accident, in code, before
> anyone decided it.

A shared library, if it turns out to be warranted, is its own flake output package that
plugins consume as a dependency — never plugins bundled together, which
[ADR-0041](../../docs/adr/0041-a-plugin-is-a-package-carrying-both-halves.md) forbids in
spirit and packaging in fact.

The overlap, for reference, is already visible from a symbol outline alone: both files
carry `PURPOSE`/`EXPOSURE` constants, `Refused`, `run`, `check_scope`,
`secret_artifact`/`public_artifact`, `gate`, `mint`, `prospective`, then verb handlers.
Split along those seams *within* each plugin.

# Tasks
- [x] `plugin_pgp.py` becomes `plugin_pgp/`, split along its own seams
- [x] `plugin_age.py` becomes `plugin_age/`, split along its own seams
- [x] Packaging still produces one executable per plugin, unchanged from outside
- [x] Tests pass; no behaviour change intended and none observed
