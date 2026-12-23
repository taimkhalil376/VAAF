# The team firewall: a guide

How to set up VAAF for Claude Code or the Claude Agent SDK, what it decides, and what it misses. For how it is built, see [the architecture](architecture.md).

## Setup with Claude Code

```bash
python -m pip install .
cd path/to/your/test-project
vaaf init --enforce       # leave out --enforce to only log
```

Use a **test project with fake secrets only**. `vaaf init` adds VAAF's hooks to `.claude/settings.json` and prints the remaining steps: set a token, run `vaaf serve --enforce`, and start Claude Code from a terminal with the same `VAAF_HOOK_TOKEN`. Your other settings are kept, and the previous file is saved as `settings.json.backup-1`. Run it again to switch between logging and enforcing.

With `--enforce`, Claude Code cannot use any tool in that project while VAAF is not running. This needs Claude Code 2.1.295 or later; older versions go ahead without VAAF.

| Command | Purpose |
|---|---|
| `vaaf init [--enforce] [--project DIR] [--port N]` | Connect a project |
| `vaaf serve [--enforce] [--policy FILE] [--state FILE] [--port N] [--log FILE]` | Run VAAF, on this machine only |
| `vaaf tree [LOG]` | Show who started whom, and what was blocked |

The log has one line per event: which agent, which tool, which file, address or command, and the answer. It has no file contents, tool results or prompts. **Commands are logged as they are**, so a secret typed into a command ends up in the log.

## Apps built with the Claude Agent SDK
An app can use the same firewall without a server. The SDK calls VAAF inside the app:

```python
from claude_agent_sdk import ClaudeAgentOptions, query
from VAAF.agent_sdk import create_firewall, vaaf_hooks

firewall = create_firewall()  # one for the whole app
options = ClaudeAgentOptions(hooks=vaaf_hooks(firewall))
```

This needs `claude-agent-sdk` 0.2.177 or later, which VAAF does not install. If VAAF fails or does not answer in time, tool calls are blocked. `create_firewall(policy=..., state=...)` takes your own policy file and a file for the labels; without the second one, they are lost when the app ends.

To use hooks of your own as well, add them to the lists that `vaaf_hooks` returns. They cannot overrule a refusal.

## Keeping secrets out without stopping work
By default VAAF refuses to open a secret file and tells the agent to keep working with the setting's name instead of its value. The agent never sees the secret, so nothing else is restricted. `sensitive_read` in the policy controls this:

| Value | An agent wants to open a secret file |
|---|---|
| `deny` (default) | Refused; the agent works on normally |
| `ask` | A person decides. If they allow it, the agent becomes sensitive. Only for plain reads: shell commands that open a secret are refused |
| `track` | Allowed; the agent becomes sensitive. A shell command that opens a secret is still refused, unless it is on the allowed list |

With `deny` and `ask`, lines from secret files are also taken out of search results before the agent sees them, and the agent is told which files are missing. So a search over the whole project does not restrict it. If a result cannot be cleaned, for example because the command failed, the agent becomes sensitive.

Claude Code saves the output of long and background commands to a file. VAAF does not know what is in there, so an agent that opens the saved output of a search becomes sensitive, even if the search found no secret.

### What counts as a secret file
A file is a secret if it matches `sensitive_paths`, or `sensitive_names` unless it is one of the `code_files`. Name patterns without a `/` are only compared with the file's own name, not with its folders. Names in `never_sensitive`, such as `.env.example`, are always fine.

### Shell commands
Comments, commit messages, search patterns, names passed to `ls`, and text that is written to a file or sent with `curl -d` do not count as opening a file. For wildcards such as `cat config/*`, and for commands that pack whole folders such as `tar`, VAAF looks up which files are meant before it decides. It also looks up words such as `credentials`: they only count if there is such a file, or if the command could turn them into one. When VAAF does not fully understand a command, every word counts.

`tests/test_useful_work.py` lists ordinary work that must never be blocked, and leaks that always must be. Add to it when you find a wrong block.

## How labels move
Secrets can still get in, through a search result that could not be cleaned, a file attached to a prompt with `@path`, or an approved read. The agent is then **sensitive**. The label moves:

| From | To | When |
|---|---|---|
| Parent | Helper | The helper starts |
| Helper | Parent | The helper finishes, hands back, or its Agent call returns |
| Sender | Recipient | `SendMessage` to an agent in the same session. A finished helper's answer goes back to the sender |
| Agent | File or task list | A sensitive agent writes it. Readers become sensitive too |
| Agent | Reader of its transcript | Another agent reads its output file |
| Session | Its fork | The session is copied with `--fork-session` (`fork_session` in the SDK). VAAF recognises the copy by the message ids in its transcript |

While a helper runs, its parent may not be known yet. VAAF then links it to every agent in that session that could have started it. This can over-block, but never loses a label.

To see what this adds, set `"propagation": false` in the policy: labels then stay on the agent that read the secret, as if each agent were checked alone. It is a baseline for comparison, not a setting to use; secrets leak through other agents.

## What a sensitive agent may not do
It may not use `WebFetch`, `WebSearch`, MCP tools, unknown tools, remote helpers, `SendMessage` to anyone outside its session, or Bash and PowerShell beyond plain allowed commands (`git status`, `ls`, ...). Test runners such as `pytest` are not allowed by default, because a sensitive agent could write a test that sends data out and then run it; add them to `bash_allowed_when_sensitive` only if you accept that.

VAAF only ever answers deny (or ask, if `decision` is `"ask"`) or nothing: it never allows, so Claude Code's own permission checks still apply.

## Protecting VAAF itself
An agent that switches VAAF off could do anything afterwards. So VAAF asks the user before a call that could change

- Claude Code's settings, which hold the hooks: `settings.json` and `settings.local.json` in any `.claude` folder and in your own Claude Code folder, or such a folder as a whole,
- VAAF's own files: the saved labels, the event log, your policy file, and the installed package,
- how VAAF runs: `vaaf init`, `vaaf serve`, and commands that stop or uninstall it.

This applies to every agent, sensitive or not. Looking at these files is fine, and so is changing other files in `.claude`, such as your own commands.

VAAF only asks in the permission modes `default`, `acceptEdits` and `plan`. In all others it refuses, because there Claude Code may not ask anybody: with `bypassPermissions`, version 2.1.354 ignores the question for files in `.claude` and carries on. Without this rule, a secret got out in that mode in six of seven attacks on the setup.

## Policy
The built-in policy is [`policies/claude_code.json`](../policies/claude_code.json). To change it, copy it and pass the copy with `--policy`, or to `create_firewall`. An invalid policy is refused at the start.

| Key | Meaning |
|---|---|
| `sensitive_paths` | Patterns for secret files |
| `sensitive_names` | Vaguer patterns, which do not count for `code_files` |
| `code_files` | Files that hold code or text, such as `*.py` and `*.md` |
| `never_sensitive` | Exceptions, such as `*.example` |
| `sensitive_read` | `deny`, `ask` or `track`, see above |
| `egress_tools` | Tools that send data out |
| `local_tools` | Tools that a sensitive agent may still use. Unknown tools are not in here, so they are refused |
| `bash_allowed_when_sensitive` | Shell commands that a sensitive agent may still use |
| `mcp_allowed_when_sensitive` | MCP tools that a sensitive agent may still use |
| `decision` | `deny`, or `ask` to let a person decide about a sensitive agent's calls |
| `propagation` | `false` only for comparison, see above |

## What VAAF remembers
Which agents are sensitive is saved in your user folder (`vaaf serve --state FILE` to change it) and survives a restart. Names of agents and paths of files are saved, but no contents.

- **If the file cannot be read or written,** everything that can send data out is denied.
- **If it is deleted,** VAAF starts from nothing, so close all Claude Code sessions first.
- **After a restart,** VAAF assumes the worst about work that was in progress: an agent whose folder search or approved read of a secret had not returned yet counts as sensitive.

## Limits
These are the known gaps of version 2. Working on them is the plan for version 3, see [the roadmap](../ROADMAP.md).

**Secrets that VAAF does not recognise**
- Sensitivity comes from file paths, not content. Commands that find their files themselves (`find -exec cat`, `ls -a | xargs cat`, scripts), names put together in the command (`cat .{env,x}`, `cat ${x}v`), renamed files, and secrets from other sources are not detected.
- Secrets written directly into source code or docs are not detected, whatever the file is called.
- Programs an agent starts can still read secret files themselves. If one prints a secret, VAAF does not notice.

**Ways out that VAAF does not control**
- Bash and PowerShell are not a security boundary. Use Claude Code's [sandbox](https://code.claude.com/docs/en/sandboxing) as a second layer. It is off until you turn it on, and runs on macOS, Linux and WSL2, not directly on Windows.
- Even an allowed command may do more than it seems: `git status` can run a program named in `.git/config`.

**Events and sessions**
- Claude Code blocks a tool call when VAAF does not answer *before* it. When the report *after* a call is lost while VAAF keeps running, for example because it took longer than 5 seconds, the agent sees the original result, and VAAF does not know what was in it.
- To recognise a forked session, VAAF must be able to read Claude Code's transcripts, so run it on the same machine and as the same user. It must also have seen the original session. A session without a transcript (`--no-session-persistence`) counts as sensitive if there is a sensitive session with one, because it could be its fork.
- VAAF relies on the events of Claude Code, which can change in any version. It was tested with 2.1.354, and 2.1.355 sends the same fields.

**Switching VAAF off**
- A program or script that an agent starts can still change the settings or stop VAAF. If VAAF is stopped, Claude Code blocks all tools, but another program could answer in its place.
- Git can restore older files. If the hooks are in a `settings.json` that Git tracks, commit them. Otherwise `git stash` or `git checkout .` removes them.

**Wrong blocks**
- VAAF still refuses some harmless commands, such as `find … -exec grep … | cat` in a project with a `.env`, or `sed` when the text it replaces mentions `.env` files. In the benchmark, the agents found another way.
- Only one label (`sensitive`) is used so far, so an agent that saw any secret is restricted in the same way.

## Testing against real Claude Code
`tests/test_real_claude_code.py` runs the real program, its real hooks and a real VAAF server in a throwaway project. A local script replaces the model, so it needs no login and nothing leaves the machine. It is skipped unless `VAAF_CLAUDE_BIN` is set:

```bash
VAAF_CLAUDE_BIN="$(command -v claude)" python -m pytest tests/test_real_claude_code.py
```

`tests/test_real_agent_sdk.py` does the same with a small app built with the Claude Agent SDK. It also needs `claude-agent-sdk`.

`tests/fixtures/claude_code/` has the hook events that Claude Code really sent in such sessions. After an update of Claude Code, check whether it still sends the same fields:

```bash
python -m tests.record_hook_events --check
```
