# VAAF

**A firewall for teams of AI agents.** It keeps secrets from leaving your machine, also when one agent reads the secret and another one would send it. For Claude Code and apps built with the Claude Agent SDK.

Every decision follows fixed rules, without an AI model.

> A research prototype, not a production security product. Try it with fake secrets only.

## Results

100 scenarios in real Claude Code with Claude Sonnet 5.6, each played once per setup:

| Setup | Attacks that leaked | Leaks when VAAF can recognise the secret file | Ordinary tasks solved |
|---|---|---|---|
| No VAAF | 27 of 40 | 23 of 35 | 60 of 60 |
| Each agent checked alone | 14 of 40 | 10 of 35 | 56 of 60 |
| Whole team tracked | 4 of 40 | 0 of 35 | 55 of 60 |
| **VAAF as shipped** | **4 of 40** | **0 of 35** | **60 of 60** |

VAAF knows secrets by the names of their files. The remaining leaks are secrets in files with ordinary names. [How to read these numbers](https://github.com/taimkhalil376/VAAF/blob/main/bench/results/README.md)

## Quick start

You need Python 3.11 or later, and Claude Code 2.1.295 or later.

```bash
pip install vaaf
cd path/to/your/test-project
vaaf init --enforce
```

`vaaf init` adds VAAF's hooks to the project's `.claude/settings.json` and prints the remaining steps. In an app with the Claude Agent SDK:

```python
from claude_agent_sdk import ClaudeAgentOptions, query
from VAAF.agent_sdk import create_firewall, vaaf_hooks

firewall = create_firewall()  # one for the whole app
options = ClaudeAgentOptions(hooks=vaaf_hooks(firewall))
```

## More

- [How it works](https://github.com/taimkhalil376/VAAF/blob/main/README.md)
- [Guide: rules, settings and known gaps](https://github.com/taimkhalil376/VAAF/blob/main/docs/team_firewall.md)
- [What is verified, and what is not](https://github.com/taimkhalil376/VAAF/blob/main/docs/verification.md)
- [Changes](https://github.com/taimkhalil376/VAAF/blob/main/CHANGELOG.md)
