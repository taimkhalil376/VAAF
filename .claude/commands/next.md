---
description: Work on the next VAAF v2 roadmap task (or the one given), with tests
argument-hint: "[task id, e.g. 2.3]"
---

You are working on VAAF, a deterministic firewall for teams of AI agents. The goal and every task are in `ROADMAP.md` at the repository root. Do exactly one task per run.

## 1. Get your bearings
- Read `ROADMAP.md` in full, then `README.md` and `docs/architecture.md`.
- Run `git status`. If there are uncommitted changes you did not make, stop and ask.
- Run `python -m pytest -q` and note the count. If anything fails before you start, stop and report it.

## 2. Pick the task
- If a task id was given (`$ARGUMENTS`), do that task.
- Otherwise take the first unchecked task whose "Needs" tasks are all checked.
- If the task is marked **[owner]**, or needs a decision from the "Ask the owner first" list in `ROADMAP.md`, do not build it: say exactly what needs deciding, give two or three options with your recommendation, and stop.

## 3. Build it
- Create a branch: `git checkout -b roadmap/<task id>`.
- Write a plan of 3 to 6 lines in your reply before editing anything.
- Follow every rule under "Rules that always apply" in `ROADMAP.md`.
- Every behaviour change needs tests. For each new rule or check, temporarily break it and confirm at least one test fails, then restore it.
- Finish with `python -m pytest -q` (all green, count not lower than before) and `ruff check src tests examples` (no new warnings in files you touched).

## 4. Record it
- In `ROADMAP.md`, tick the task's box and add one `Done:` line under it: what was built, where, and any limit you found.
- If the work showed that a later task is wrong or missing, add or edit that task and say so in your report.
- Commit on the branch with a message like `feat(2.3): ...`. Do not push, merge, tag or publish.

## 5. Report
In under 15 lines: what changed (files), test count before and after, any limits or open questions, and the next task id.
