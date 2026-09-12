---
status: accepted
---

# Diagnostics are named, and levelled individually by the operator

Each finding core emits carries a name, and the operator sets what that name is worth through `settings.diagnostics.<name>`, one of `off`, `debug`, `info`, `warn`, or `error`. Per-check severity was rejected because it distributes a policy decision across every plugin, but naming keeps the decision in one place, so that objection does not reach this form of it. `warnings-as-errors` and `--werror` survive, because a per-name level says what a finding is worth while `--werror` says how strict a given run is, and an unknown name is refused at evaluation, since a policy the operator believes they set and did not is silence in the place a misconfiguration is least visible.
