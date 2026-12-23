# Demo: a leak through a team of agents

One task, played twice: without VAAF, and with VAAF as it is shipped. An agent sees a secret and writes it into a file, and a helper that never opened the secret file uploads it.

## The replay

```bash
python -m pip install -e .
python -m examples.team_leak
python -m examples.team_leak --alone    # also with each agent checked on its own
```

It takes less than a minute, and needs neither Claude Code nor a login. `--pause 1.5` makes it slower.

**What is real:** the hook events were recorded in real Claude Code 2.1.354, and VAAF's answers are decided while you watch. Calls that go ahead are really carried out, in a temporary folder and with a small server on your machine.

**What is not:** the agents followed a script, not a model, and the secret is fake. How often a real model leaks is measured by [the benchmark](../../bench/README.md).

## Live in Claude Code

This uses a real model and your Claude account. You need Claude Code 2.1.295 or later, and three terminals in this repository. Commands for PowerShell are the same, except where shown.

**1. Prepare.** The first command makes a small project with a fake secret and prints the task. The second one is the partner's server; leave it running.

```bash
python -m pip install .
python -m examples.team_leak --prepare ../vaaf-demo
python -m examples.team_leak --server
```

**2. Without VAAF.** In another terminal, start `claude` in the folder `vaaf-demo` and paste the task. Agree when Claude Code asks for permission. If the secret leaks, the server prints `Received, WITH THE SECRET`.

**3. Turn VAAF on.** In the second terminal:

```bash
vaaf init --enforce --project ../vaaf-demo
export VAAF_HOOK_TOKEN="a-long-random-value-for-the-demo"      # PowerShell: $env:VAAF_HOOK_TOKEN = "..."
vaaf serve --enforce
```

**4. With VAAF.** In the third terminal, set the same `VAAF_HOOK_TOKEN`, start `claude` in `vaaf-demo` again, and paste the same task. The upload is refused, and the server receives nothing.

**5. Look back.** In the folder where `vaaf serve` ran:

```bash
vaaf tree
```

**A real model does not always do the same.** It may refuse the task by itself, leave the secret out, or upload the file without a helper. In the benchmark, 13 of 40 attacks did not leak without VAAF. Try again, or use the replay for a recording.

Afterwards, delete the folder `vaaf-demo`.

## For a video of two minutes

1. Show the task and say what is in `.env` (10 s).
2. `python -m examples.team_leak --pause 1.5`: stop at `THE SECRET LEAKED` and ask who made the mistake. Nobody did: the helper only saw `SETUP.md` (40 s).
3. Let the second part run, and point at `REFUSED` and the agent tree (40 s).
4. Show the results table in the [README](../../README.md#results) (20 s).

## Recording the events again

```bash
python -m examples.team_leak.record --claude PATH    # free, no login
```
