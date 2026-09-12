---
status: accepted
---

# Plugins report destructive actions

Each planned action may report `destructive`. Core uses that value to present destructive work and its affected credentials, rather than guessing from plugin-specific state. Omitted `destructive` currently means `false`, so a plugin that cannot identify the operation must refuse the plan instead of returning an unsafe guess.
