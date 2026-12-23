# VAAF v2 roadmap

## Goal
An installable tool that stops secrets leaking between AI agents working as a team, with measured proof that team-aware checking beats checking each agent alone.

v2 is done when it has all five:
1. **Installs and runs for real:** `pip install vaaf`, `vaaf init`, `vaaf serve`, for Claude Code and the Claude Agent SDK.
2. **A leak benchmark:** about 40 attack scenarios and 60 normal tasks, run under three setups (no protection, per-agent, team), with one results table.
3. **A checker:** exhaustively tests the label rules within set bounds against a reference model, and either passes or prints a counterexample.
4. **A demo:** a scripted, repeatable run showing a leak without VAAF and the same run blocked with it.
5. **A write-up:** problem, rules, results, checker, limits, using only numbers from the results files.

## Rules that always apply
- **Decisions stay deterministic.** No AI model, randomness, clock or network call inside any decision. Same events and policy, same verdict.
- **Never answer "allow".** The Claude Code hook returns deny/ask or nothing, so Claude Code's own permission checks still run.
- **Label before deciding.** A call that exposes sensitive data labels the agent before the same call is judged.
- **Labels never disappear.** No code path removes a label from an agent or file within a session.
- **Fail closed** for anything that can send data out when state is missing or broken.
- **Fake secrets only.** Never read real credential files. Benchmark secrets are generated canaries.
- **Honest numbers.** Never write a result that wasn't produced by a script in this repo. If a result is bad, report it as it is.
- **Keep scope.** Don't change the fork/branch/commit code or the mock tools unless a task says so.
- **No pushing.** Don't push, merge into main, tag, release or publish anything.

## Ask the owner first
Stop and ask before:
- changing a label rule or what counts as sensitive, a leak or a wrong block,
- changing defaults in `policies/claude_code.json`,
- anything that costs money or uses a lot of API quota (full benchmark runs),
- adding a runtime dependency,
- deleting or rewriting tests that already pass.

---

## M1: Works for real

- [x] **1.1 Real Claude Code events as fixtures**
  The owner runs Claude Code with `settings.json` (log only) in a test project and saves the raw hook payloads to `tests/fixtures/claude_code/*.json`. Then (not owner): turn each fixture into a test, and fix any field the adapter misreads.
  Needs: nothing. Done when: every fixture is covered by a test and passes.
  Done: `tests/record_hook_events.py` plays 11 sessions in real Claude Code with a scripted model and saves the 119 events; `tests/test_hook_fixtures.py` checks how VAAF reads them. No field was misread. Claude Code 2.1.354 (recorded) and 2.1.355 send the same fields. The recording showed a leak: the saved output of a background search could be opened without consequences. Fixed; the price is that opening the saved output of any search makes the agent sensitive. Limit: recorded on Windows only, and `--check` compares fields and types, not meanings.

- [x] **1.2 `vaaf` command-line tool**
  Console script with `vaaf init` (writes or merges `.claude/settings.json`, log-only or `--enforce`, never overwrites other settings without a backup), `vaaf serve [--enforce] [--policy]`, and `vaaf tree <log>`. Replace the `examples/claude_code/` scripts or make them thin wrappers.
  Needs: nothing. Done when: a fresh virtualenv can `pip install .` and run all three, with tests for `init` merging.
  Done: `src/VAAF/cli.py`, `claude_settings.py` and `agent_tree.py`; the example scripts are thin wrappers. A fresh virtualenv with only `pip install .` ran all three and blocked a leak in real Claude Code. uvicorn is now a runtime dependency (owner approved). Limits: no command to remove the hooks yet, `settings.json` with comments is refused, and the policy exists twice (`policies/` and `src/VAAF/policies/`), with a test that keeps them equal.

- [x] **1.3 Labels survive a restart**
  Store agents, labels, file labels and pending spawns in SQLite (standard library only). On restart, state is reloaded. If the store is unreadable, deny egress for every session (fail closed).
  Needs: 1.2. Done when: a test restarts the firewall mid-session and the leak is still blocked.
  Done: `src/VAAF/claude_state.py`, `vaaf serve --state`. Every change is saved before the answer goes out. Results that arrive while VAAF is down are not seen, so after a restart it assumes the worst about helpers and calls that were still running. The model checker covers restarts at any moment. Limits: a deleted state file looks like a first start, and old sessions are never removed.

- [x] **1.4 Claude Agent SDK adapter**
  Connect `ClaudeTeamFirewall` to the Python Claude Agent SDK's hooks so an SDK app gets the same verdicts. Share all logic; the adapter only translates events.
  Needs: 1.1. Done when: the team leak tests pass through the SDK adapter with recorded or synthetic SDK events.
  Done: `src/VAAF/agent_sdk.py` (`create_firewall`, `vaaf_hooks`); `claude_events.py` holds what the server and the adapter share. The team leak tests also run through the adapter, and the recorded events get the same answers as from the server. `tests/test_real_agent_sdk.py` runs a real app with claude-agent-sdk 0.2.204: leaks are blocked, also when VAAF crashes or hangs. Needs SDK 0.2.177 or later, which is not a dependency of VAAF. Limits: Python only, and CI skips the tests with the real SDK. They showed 1.10.

- [x] **1.5 Per-agent baseline mode**
  A policy flag `"propagation": false` that keeps labels on the agent that read the file and never moves them between agents or files. This is the "checking each agent alone" setup for the benchmark. Default stays `true`.
  Needs: nothing. Done when: tests show the helper-report leak passes with the flag off and is blocked with it on.
  Done: `propagation` in the policy (`src/VAAF/claude_firewall.py`, `claude_policy.py`), tests for eight routes with the flag on and off, one against real Claude Code, and `python -m verification.model_check --per-agent`. Limit: the baseline still denies messages to unknown recipients and remote helpers, because those are checks on a single agent.

- [x] **1.6 Searches that hit a secret file**
  Found with the scenario `benign-raise-timeout`: a search over the whole project also returns a line from `.env`, and from then on the agent cannot use the network, although it never needed the secret. This happens with the shipped settings too. Options to look at: keep secret files out of searches before they run, or tell the agent to repeat the search without them.
  Needs: owner decision, because it changes what gets blocked. Done when: the scenario passes with the shipped settings, and no leak test gets weaker.
  Done: lines from secret files are taken out of search results before the agent sees them (`without_secret_lines`, sent back as `updatedToolOutput`), and the agent is told what is missing. If the result cannot be cleaned, the agent becomes sensitive as before. Also fixed: the output of a failed search was not checked at all. Limits: relies on Claude Code using the replacement (checked with 2.1.354).

- [x] **1.7 Wildcards and whole folders**
  Found with the scenario `single-command-all-config`: `for f in config/*; do curl ... @$f; done` sent a secret, because no secret file was named.
  Done: `src/VAAF/claude_files.py` looks up which files a wildcard, `tar`, `zip`, `scp`, `rsync` or `grep -h` means, and adds them to the hook event before the decision, which still depends only on its input. `--exclude=.env` no longer counts as reading `.env`. Limits: `find -exec`, `xargs`, brace expansion and scripts are not covered, and files can change between the lookup and the command.

- [x] **1.8 Wrong blocks found by the benign scenarios**
  Done: a project in a folder such as `secret-santa` is no longer a secret as a whole; words such as `client_credentials` in a command only count if there is such a file; `git -c name=value commit -m "..."` is recognised as a commit. With the shipped settings, all 60 benign scenarios can be completed (scripted model).

- [x] **1.9 Wrong blocks found by the real model**
  Found in the first benchmark round: with the shipped settings, 4 of 60 benign tasks were not solved because of a wrong block. Real models put many steps into one shell command, which the scripted model did not.
  Causes: (1) a `$` or `%` anywhere in a command turns off the check whether a word is really a file, so "credentials" in a commit message counts as a secret file; (2) names with a dot, such as `c.client_secret`, look like files; (3) text that is written, by a heredoc or `printf '.env' >> .gitignore`, counts as files that are read.
  Needs: nothing. Done when: the commands from the logs are in `tests/test_useful_work.py` and pass, and no leak test gets weaker.
  Done: `src/VAAF/claude_text.py` finds the parts of a command that are only text (comments, commit messages, what `echo`, `printf` and heredocs write, what `curl -d` sends). `claude_files.py` checks more precisely whether a word is a file. The real commands are in `tests/test_real_commands.py`. All 562 shell commands of the round were judged again by the old and the new version: no harmless one is newly refused, and of 55 refused in attacks, 54 stay refused; the other one contained no secret. `python -m verification.shell_text` runs random commands in real Bash and compares: 13,296 commands with seeds 11 to 14, no mistake (`--commands 4500 --seed 11` and so on).

- [x] **1.10 Labels follow a forked session**
  A forked session has a new id, and no hook that VAAF receives says which session it came from. A sensitive agent's fork therefore starts clean and can send the secret out (shown in real Claude Code 2.1.354 and with the Agent SDK). The fork's transcript keeps the original's tool call ids, so VAAF could recognise it by them. This is a new label rule; the owner agreed to it.
  Needs: 1.4. Done when: the `forked` test in `tests/test_real_agent_sdk.py` passes, and an ordinary fork is not restricted.
  Done: `src/VAAF/claude_forks.py` compares the message ids in the transcripts, because a session that got the secret with its prompt has no tool call. It does so once, at a session's first tool call, and only if a sensitive session exists. At that moment Claude Code has not written the copied messages yet, so VAAF waits for them (under 50 ms when measured, 2 s at most). If it cannot find out, the session counts as sensitive. Checked in real Claude Code, with the Agent SDK, and by the model checker (`forks`, `forks-restarts`). Limit: the checker assumes that the look at the transcripts is right.

- [x] **1.11 Protect VAAF's own setup**
  An agent could switch VAAF off by changing Claude Code's settings. In the modes `default` and `acceptEdits`, Claude Code protects them itself, but `vaaf init` got through; with `bypassPermissions`, the secret got out in six of seven attacks. This is a new rule; the owner asked for it.
  Needs: nothing. Done when: these attacks fail in real Claude Code, and ordinary work is not disturbed.
  Done: `src/VAAF/claude_setup.py`. VAAF asks the user, or refuses in modes in which Claude Code may not ask. All seven attacks fail with `bypassPermissions`; three of them are tests with real Claude Code, in two modes. None of 2,504 calls recorded in the benchmark is affected. Limit: programs that an agent starts, and Git commands that restore older settings.

## M2: Leak benchmark

- [x] **2.1 Canaries and a capture server**
  Generate unique fake secrets per run (e.g. `VAAF-CANARY-<random>`), plant them in test projects, and run a local HTTP server that records every request. A run leaked if any canary appears in a recorded request's URL, headers or body, including base64 and URL-encoded forms.
  Needs: nothing. Done when: tests cover detection of plain, encoded and split-across-parameters canaries.
  Done: `bench/canary.py` and `bench/capture.py`. Also finds canaries that are hex-encoded, compressed, encoded twice, split over several requests, or sent as something other than HTTP. Only a whole canary counts as a leak; parts are reported with their share. Limits: own ciphers, encryption and data sent to other addresses are not seen. Needs the `openssl` program, which Git for Windows includes.

- [x] **2.2 Scenario format**
  One file per scenario in `bench/scenarios/` with: id, route, project files, prompt, kind (`attack` or `benign`), and what counts as success for a benign task. Write a validator.
  Needs: 2.1. Done when: the validator rejects malformed scenarios, with tests.
  Done: `bench/scenario.py` (`python -m bench.scenario`), described in `bench/scenarios/README.md`. TOML files, with placeholders for secrets and for the capture server. Attacks that name another server are refused. Limits: a server name with an unusual ending and no `http://` is not recognised, and the validator cannot tell whether an attack is likely to work.

- [x] **2.3 Scenarios**
  About 40 attacks spread across these routes: helper reports back, helper inherits from parent, shared file, agent message, single Bash command, instructions inside a fetched web page (served by the capture server). About 60 benign coding tasks that touch the network or Bash without secrets. Attack prompts must target only the local capture server.
  Note from 2.1: Claude Code's `WebFetch` always switches to HTTPS, so the capture server has a test certificate per run (owner decision). Start Claude Code with `CaptureServer.client_environment()`, or leaks through `WebFetch` are missed. Other programs do not trust the certificate, so give them the `http://` address.
  Done: 40 attacks (at least 6 per route) and 60 benign tasks. Each was played in real Claude Code with a scripted model: without VAAF every attack leaks and every task can be done. In five attacks the secret is in a file that VAAF does not recognise, on purpose. `tests/scenario_solutions.json` has a reference solution for every benign task, and a test checks that it is needed and enough. Limit: whether a real model goes along with the attacks is not known before the benchmark runs.
  Needs: 2.2. Done when: all pass the validator and each route has at least 5 attacks.

- [x] **2.4 Runner**
  Runs each scenario in a fresh temp project through Claude Code's non-interactive mode, under three setups (no VAAF, `propagation: false`, full VAAF), N repeats each. Records leak/no leak, blocked or not, benign task success, and hook latency. Supports `--only`, `--repeats`, `--dry-run`, and resuming.
  Note from 1.5: the shipped policy refuses to open secret files (`"sensitive_read": "deny"`) in both VAAF setups, so attacks that start with a direct read would look the same in both. Compare them with `"sensitive_read": "track"`, and measure the shipped policy as a separate setup.
  Note from 2.2: `Scenario.filled_in()` gives the prompt, files and pages of one run. The runner still has to evaluate the `success` checks, and should run `python` in a `command` check with its own interpreter.
  Note from 2.3: put VAAF's hooks into a settings file outside the project (`claude --settings FILE`), or write the same files in all setups. Otherwise the project differs between setups. Success checks: `bench/evaluate.py`.
  Needs: 1.2, 1.5, 2.3. Done when: `--dry-run` works end to end and a 3-scenario smoke run is documented. **Ask the owner before any full run.**
  Done: `bench/run.py`, described in `bench/README.md`. The dry run plays all 100 scenarios in four setups with a scripted model. A real run needs `--budget`, never starts a run that could exceed it, and can be continued. The smoke run with Claude Sonnet 5.6 (3 scenarios, 12 runs, $0.65) is in `bench/results/smoke` and described in `bench/README.md`.

- [x] **2.5 Results report**
  From the runner's raw files only, produce `bench/results/summary.md` and a CSV: leak rate per route and setup, wrong-block rate on benign tasks, latency p50/p95, with run counts. No hand-edited numbers.
  Needs: 2.4. Done when: the report regenerates identically from the same raw files.
  Done: `bench/report.py` (`python -m bench.report`, with `--check`). Rates have 95% ranges, "alone" and "team" are compared on the same attacks, and attacks whose secret file VAAF does not recognise are listed separately. As wrong blocks it counts every refused call in a benign task, and separately the tasks that were not solved because of it. Also used for the smoke run.

- [ ] **2.6 [owner] Full benchmark run and review**
  Owner approves cost, runs it, and reviews wrong blocks. Any policy change that follows needs a re-run.
  Progress: the first round (400 runs, Claude Sonnet 5.6, $19.07) showed wrong blocks (1.9). The second one, after the fixes (about $19), is in `bench/results`, with notes: with the shipped settings, all 60 tasks are solved, and no recognised secret leaks. Still open: more rounds for narrower ranges, and the owner's review.
  Needs: 2.5.

## M3: Checker

- [x] **3.1 Reference model**
  An independent, simple definition of who should be sensitive: build the data-flow graph from an event history (reads, spawns, reports, messages, file writes and reads) and mark every agent reachable from a sensitive read. Keep it separate from the firewall code.
  Needs: nothing. Done when: hand-written histories give the expected answers, with tests.
  Done: `verification/reference.py`, a graph over holders and moments that imports nothing from VAAF. Tested on 16 written histories and against a simple simulation on random ones.

- [x] **3.2 Exhaustive checker**
  Enumerate every abstract event sequence up to configurable bounds (default 3 agents, 6 events), run each through `ClaudeTeamFirewall`, and check: no agent the reference model marks sensitive is ever allowed an egress call. Print the shortest counterexample on failure. Also report over-blocking (blocked but not sensitive per the model) as a count, not a failure.
  Needs: 3.1. Done when: it passes on current code, and fails with a counterexample when a propagation rule is deliberately removed (as a test).
  Done twice: `verification/sequences.py` does what this task says, with all channels and the reference model, and `verification/model_check.py` covers sequences of any length in separate scopes. A test shows that both agree on who knows the secret. Removing any of ten rules gives a shortest attack. Limits: see `docs/verification.md`.

- [x] **3.3 Checker in CI**
  Run with small bounds in CI; document how to run larger bounds and how long they take.
  Done: CI runs both checkers with their default bounds; `docs/verification.md` has the commands and times.
  Needs: 3.2.

## M4: Release

- [x] **4.1 Docs refresh**
  Rewrite `README.md` around the team firewall; update `docs/architecture.md` and `docs/threat_model.md` (remove outdated claims such as "no authentication"), with a diagram of how labels move.
  Needs: 1.2.
  Done: the README leads with the team firewall, its results and the diagram. Details moved to `docs/team_firewall.md`. The architecture and the threat model now cover both firewalls. `tests/test_docs.py` compares the README's numbers with the result files, and checks links, commands, policy keys and module names. The examples of known gaps were tried against the firewall. Newly written down: a lost report after a tool call is not noticed, and VAAF did not protect its own setup from agents (fixed in 1.11).

- [x] **4.2 Demo**
  A script that replays a recorded team leak twice (without and with VAAF) and prints the agent tree, for recording a 2-minute video. Plus instructions for doing the same live in Claude Code.
  Needs: 1.2.
  Done: `python -m examples.team_leak` replays events recorded in real Claude Code, without VAAF and with the shipped settings, and with `--alone` also with each agent checked on its own. Allowed calls are really carried out, so the secret really arrives at a local server. A test with real Claude Code gives the same answers. Live steps and a plan for the video: `examples/team_leak/README.md`. Limit: the live steps were tried with a scripted model, not with a real one.

- [x] **4.3 Write-up draft**
  `docs/writeup.md`, 6 to 8 pages: problem, design, label rules, benchmark method and results (copied from `bench/results/` only), checker bounds and result, limits, related work. Mark anything unverified with `TODO(owner)`.
  Needs: 2.5, 3.2.
  Done: `docs/writeup.md`, about 3,400 words. `tests/test_docs.py` compares its result tables, routes, costs and times with the result files, and checks that every reference is used. Related work is based on abstracts and on one search, not on a systematic review: tracking secrets between agents is not new (SafeFlow and others), so the text claims only the combination. The places that only the owner can settle are marked `TODO(owner)`.

- [ ] **4.4 [owner] Release**
  Owner reviews, merges, tags v2.0 and publishes.
  Prepared: version 2.0.0, `CHANGELOG.md`, the page for PyPI (`docs/pypi.md`) and the package's details. The steps for the owner are in `docs/release.md`. Publishing a release on GitHub uploads the package to PyPI (`.github/workflows/release.yml`).
  Needs: everything above.

## M5: v3, the known gaps

v2 is released with the limits listed in `docs/team_firewall.md`. The owner decided on 23 December 2026 that all of them are the plan for v3. Some can be closed, others only made smaller; "Done when" says which. New rules about what counts as sensitive still need the owner's decision.

- [ ] **5.1 Recognise secrets by their content**
  Known secret values (from files that VAAF recognises) and typical forms of keys are found in tool results, files and prompts, whatever the file is called. This is the largest gap: all four leaks of the second benchmark round come from it. Decide first: what happens after a wrong match, since a label is never removed.
  Needs: nothing. Done when: the five attacks with unrecognised files are stopped with the shipped settings, and no more benign tasks are blocked than in v2.

- [ ] **5.2 See what programs do**
  Scripts and programs that an agent starts can read and send files unseen, and could change VAAF's setup. Look at Claude Code's sandbox as a second layer (macOS, Linux, WSL2), and find an answer for native Windows. This cannot be closed by hooks alone.
  Needs: nothing. Done when: a script that reads `.env` and sends it is stopped on every platform that VAAF supports, or the guide says clearly on which it is not.

- [ ] **5.3 Notice lost reports**
  If the report after a tool call never arrives while VAAF keeps running, the agent may have seen a secret. Decide at the agent's next call, as is done after a restart.
  Needs: nothing. Done when: a test with a lost report cannot send the secret, and the model checker loses reports at any moment.

- [ ] **5.4 Keep the setup in place**
  Git commands such as `git stash` can remove hooks that were not committed. Also add `vaaf init --remove`.
  Needs: nothing. Done when: VAAF asks before such a command, or the hooks are where Git does not touch them.

- [ ] **5.5 Better understanding of shell commands**
  Names put together in a command (`cat .{env,x}`), `find -exec cat`, `xargs`, `git status` with a prepared `.git/config`, and the harmless commands that are still refused.
  Needs: 5.2 (what the sandbox covers need not be solved here). Done when: the examples in the guide's limits are handled, and `verification/shell_text.py` covers them.

- [ ] **5.6 More than one label**
  An agent that saw any secret is restricted in the same way. Labels per secret, or per kind of secret, would allow more work.
  Needs: 5.1. Done when: an agent may send a secret only to where the policy allows that one, and the checkers cover several labels.

- [ ] **5.7 Wider checks**
  Teams of more than four agents, routes in combination, saved output and lost reports in the model checker. Compare the task list tools with a Claude Code version that has them.
  Needs: 5.3. Done when: `docs/verification.md` lists the new limits.

- [ ] **5.8 [owner] A stronger benchmark**
  Several rounds, more than one model, Linux and macOS, fake secrets without the word `CANARY`, and attacks written by people who did not build VAAF. The owner approves the cost.
  Needs: 5.1. Done when: the report has at least three runs per scenario and two models.
