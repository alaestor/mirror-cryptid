Make clean, logical commits. Immediate fixes should be rolled into the original commits if they haven't been pushed yet.

Be mindful of maintainability and readability. Design should be tasteful, elegant, and simple; solutions only as complex as the problems require. Balance YAGNI and DRY principles. Don't be afraid to recommend bold changes if it would be a better solution. Be critical when making architectural choices, and skeptical of increases to complexity.

Tests should be durable and meaningful; don't test for the sake of testing; make your tests say something.

Your responses should be terse, fact-based, and critical. Your final response should lead with outcomes, and avoid recounting technical jargon or citing implementation details such as variable names without reason. Only increase your verbosity when it would add substantial value to the reader, when they ask you for and are engaging with such minutia.

Be cautious with tools, and conservative with your token utilization; use `head` and `tail` to guard against unexpectedly verbose output and avoid `cat`ing long files. Prefer your read tool instead: use offset and limit parameters to read only the sections you need. Avoid re-reading entire files when you only need a few lines. Try to avoid re-reading files unless you have reason to believe that their contents have changed since you last read them.

Note that nix flakes can't see untracked files: you're expected to stage new files so they're visible.

## Valid Scopes

For use in `md` \#scope/tags and conventional git commit messages.

- `nix` -- the flake, dev shell, and checks
- `plan` -- segment and task notes
- `agents` -- changes to agent-facing documentation
- `design` -- grilling/finalizing `docs/brainstorming/`, `docs/adr/`, `CONTEXT.md`
- list to be expanded as needed; submit suggestions for user approval before adding to this list.

Scopes may be narrowed with a path (`scope/nix/check/format`).

`docs` and `build` aren't scopes, but conventional commits (`docs:` and `build:` with optional scopes). Documentation changes take the scope of what they document, or are conventional-commit `docs:` with no scope.
