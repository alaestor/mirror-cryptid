# Printed commands come from the plugin, not from core

`explain` exists to print the literal commands an operation runs
(plan/02-walking-skeleton/10-explain-and-recovery), and there are only two places that
sequence can be written: in the plugin that runs it, or in core, from a description the
plugin hands over. Core composing it is the arrangement that cannot stay true. Core knows
nothing about `sq`, about which flags a key type needs, or about which of them a plugin
happens to pass today; anything it printed would be a second implementation of the plugin's
tool invocation, maintained separately from the one that runs, and the printed form would
be wrong the first time a plugin changed a flag without telling anybody. Nothing would
catch it, because nothing executes the printed form. So the commands ride in the plugin's
own `plan` answer as argv alongside each action, and core renders them: `shlex.join` for
display, headings, ordering, nothing else. This is the same posture core already takes
everywhere about a plugin's vocabulary — it resolves names, delivers descriptors, and
declines to have opinions about the mechanism — and `explain` is where that posture is
load-bearing rather than merely tidy, because the whole point of the printed sequence is
that it is the performed one. **Considered:** a declarative command schema — the plugin
names a tool and its arguments in structured form, core assembles the argv. Rejected: it
buys nothing, since core still cannot validate what it assembles, and it adds a translation
layer between the plugin's intent and the printed text that is exactly where drift would
live. **Considered:** core shelling out with a dry-run flag and capturing what would run.
Rejected: not every tool has one, they disagree about what they print, and a question about
what would happen must never become a way of making it happen.

The consequence a plugin author inherits is that `plan` is not only a description of work
but the source of the printed sequence, and an action whose `commands` are missing prints
as an action with no commands — visibly incomplete rather than silently substituted.
