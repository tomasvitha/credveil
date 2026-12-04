# Working on credveil

For whoever changes this repository, agent or person. Using credveil is `SKILL.md`; wiring it
into a machine is `INSTALL.md`.

## Two checkouts

The directory Claude Code loads the skill from is **live**: its hooks run in every session on the
machine the moment a file changes, committed or not. Develop in another clone or a
`git worktree`, push from there, and let the live one only fast-forward (`git pull --ff-only`).
A half-written hook in the live directory is a guard that fails open, or one that refuses every
command.

## Before a commit

| Changed | Run | Read |
|---|---|---|
| anything | `python3 -m unittest discover tests`, as its own command | its exit code |
| a masking rule, a pack, the engine | `python3 scripts/compare_masking.py` | every difference, `now printed` first |
| a read-only list | `tests/test_readonly.py` | that each writing form of a listed branch is among the refused |
| the adapter, the policy, the wiring | `tests/e2e_hooks.sh` | each line against the `want:` beside it, and its exit |
| `onboard`, the SSH transport | push the branch | the CI job `onboard-e2e`, on both systems |

`compare_masking.py` runs the previous revision and the working tree over every string the tests
hold and over awkward block shapes, and lists what differs. It exists because a loosened rule
breaks no test unless the corpus already has the shape: the suite stayed green through a value
ending in a comma, a table with a rule line and a pager line inside a key, each of which leaked.
A difference that matters becomes a case in `tests/test_corpus.py` or `tests/test_operational.py`
before the rule is fixed.

`tests/e2e_hooks.sh` drives a headless Claude Code session against the hooks of the checkout it
sits in (the user's own settings are left out; `--wired` tests those instead). It checks what
unit tests cannot: that Claude Code honours the answers.

CI runs on every push, on Linux and Windows with Python 3.11 and 3.13. Read the run that belongs
to the commit: after an amend the list still shows the previous one first.

## Commit identity

This repository is public. Its commits carry a GitHub noreply address as author and committer;
set both in the clone (`git config user.name`, `git config user.email`) and check
`git log -1 --format='%an <%ae> | %cn <%ce>'` before a push. An environment that exports
`GIT_AUTHOR_*` or `GIT_COMMITTER_*` overrides the clone's config.

## What cost time before

- **A session that used credveil is on.** Its Bash output ends with `[credveil: exit code N]`, and
  the output net masks secret shapes in it, test fixtures included: a comparison printed through
  `cat` or `grep` shows `<masked>` where the fixture has a planted value. Read sources with the
  Read tool, which the net leaves alone inside a checkout, and print flags or placeholders
  instead of raw fixture text.
- **Auto permission mode hides permission failures.** A command a hook rewrote passed there and
  was refused in the default mode. Test hook changes in the default mode.
- **The model's retelling is not the tool result.** Asked to quote output verbatim, it
  substituted `<masked>` on its own. Read `tool_result` from `--output-format stream-json`.
- **Two sets of hooks answer at once** when a test adds hooks to a session that already has the
  wired ones; a block then proves nothing about the new code. `--setting-sources project,local`
  leaves the user's settings out.

## What Claude Code does with a hook's answer

Measured on Claude Code 2.1.322 (Linux); not all of it is documented, so re-check after an
upgrade with `tests/e2e_hooks.sh`.

- `PostToolUse` may replace the output of a successful call (`updatedToolOutput`). A Bash command
  that exits non-zero raises `PostToolUseFailure` instead, and nothing a hook returns there
  changes what the model sees.
- `PreToolUse` may change the call (`updatedInput`) without deciding its permission. The
  permission check then runs on the changed command and judges each part of it: a prepended
  `trap … EXIT` and a `{ …; }` group are refused, an appended command passes with an allow rule
  of its own.
- `PreToolUse` fires for the `Skill` tool, with `tool_input.skill`. A typed slash command raises
  `UserPromptExpansion` instead (`command_name`, `command_args`, `expansion_type`), which the
  model cannot trigger.
- Hooks from the settings file run for subagents with the parent's `session_id`, and a resumed
  session keeps its id. Hooks in a skill's frontmatter are dropped on resume.
