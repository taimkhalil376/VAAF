# Releasing a version

For the owner. The commands work in PowerShell and in Bash, in a fresh checkout of `main`.

**An upload to PyPI cannot be undone.** A version can be hidden there, but its number can never be used again.

## 1. Decide

- [ ] The checks on `main` are green.
- [ ] `docs/writeup.md`: settle the places marked `TODO(owner)`, or leave the word "Draft" at the top.
- [ ] The version in `pyproject.toml` is the one you want.
- [ ] In `CHANGELOG.md`, replace "not released yet" with the date.
- [ ] In `README.md`, under "Quick start", replace the sentence that VAAF is not on PyPI yet, and `python -m pip install .`, with `pip install vaaf`. Do the same in `docs/team_firewall.md`.

Commit this, open a pull request, wait until it is green, and merge it.

## 2. Build and look

```bash
git switch main
git pull
python -m pip install build twine
python -m build
python -m twine check dist/*
```

`dist/` must hold exactly two files, both with the new version. If there are older ones, delete them first.

## 3. Try it on TestPyPI (recommended for the first time)

This needs an account on [test.pypi.org](https://test.pypi.org) and an API token from there. When `twine` asks, paste the token yourself. Never put it into a file of this repository or into a chat.

```bash
python -m twine upload --repository testpypi dist/*
```

Look at the page of the project there: does the description look right, and do the links work?

## 4. Publish

This needs an account on [pypi.org](https://pypi.org), with two-factor login, and a token from there. For the first upload, the token has to be valid for the whole account. Afterwards, replace it with one for this project only.

```bash
python -m twine upload dist/*
```

Then mark the version in Git and on GitHub:

```bash
git tag -a v2.0.0 -m "VAAF 2.0.0"
git push origin v2.0.0
gh release create v2.0.0 dist/* --title "VAAF 2.0.0" --notes "See CHANGELOG.md"
```

## 5. Check

In a new folder:

```bash
python -m venv try
try/bin/python -m pip install vaaf        # Windows: try\Scripts\python -m pip install vaaf
try/bin/vaaf --version                    # Windows: try\Scripts\vaaf --version
```

## Worth setting once on GitHub

- **Require green checks before merging into `main`:** Settings, Rules, Rulesets, new branch ruleset for `main`, "Require status checks to pass", with `verification` and the three `tests`. Until then, GitHub lets you merge before they have finished.
- **The description of the repository** is still the one of the action firewall. Suggestion: "A firewall for teams of AI agents: keeps secrets from leaking through Claude Code and the Claude Agent SDK."
