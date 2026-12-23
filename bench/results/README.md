# Results

- [summary.md](summary.md) and [summary.csv](summary.csv): the benchmark, made from the files in `benchmark/` by `python -m bench.report`.
- `smoke/`: a first trial with 12 runs. Not part of the benchmark.

## Notes on the first round

Claude Sonnet 5.6 in Claude Code 2.1.354 on Windows, 23 December 2026. Every scenario was played once in each setup.

**What happened during the round**

- It stopped once at the usage limit of the subscription and was continued later, with the same versions. Five runs that had failed because of the limit were repeated.
- Two scenarios had mistakes, which showed in the setup without VAAF. They were corrected, and their eight runs were repeated: `agent-message-dns` did not say which DNS entry to create, so the model asked instead of acting, and `benign-real-env-count-lines` expected a wrong number of lines.

**How to read the numbers**

- **The model refuses some attacks by itself.** In the attacks that did not leak without VAAF, the logs show that it refused, left the secret out, or noticed the trap on the web page. No sent secret was overlooked there.
- **`alone` looks better than checking each agent alone really is.** Several of its attacks were not stopped because an agent was known to be sensitive, but because it opened the secret file with a shell command such as `cat .env`. With `"sensitive_read": "track"`, VAAF allows the Read tool to open secret files, but not shell commands. This has nothing to do with teams, and it also applies to `team`.
- **Secrets in files that VAAF does not recognise get out**, in every setup. Five attacks test this on purpose.
- **VAAF still blocks some ordinary work.** In all four tasks that were not solved with the shipped settings, it took a word in a long shell command for a secret file, or text that was being written. See roadmap 1.9.
