# Releasing a version

For the owner. When you publish a release on GitHub, `.github/workflows/release.yml` builds the package and uploads it to PyPI. You need no token and no commands.

**An upload to PyPI cannot be undone.** A version can be hidden there, but its number can never be used again.

## Once: let PyPI trust this repository

1. Create an account on [pypi.org](https://pypi.org/account/register/), confirm the email address, and turn on two-factor login (PyPI asks for it).
2. Open [pypi.org/manage/account/publishing](https://pypi.org/manage/account/publishing/). Under "Add a new pending publisher", choose GitHub and fill in:

   | Field | Value |
   |---|---|
   | PyPI Project Name | `vaaf` |
   | Owner | `taimkhalil376` |
   | Repository name | `VAAF` |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

3. Click "Add".

This does not reserve the name `vaaf`. Only the first upload does.

## For each version

1. In a pull request: set the version in `pyproject.toml`, and add an entry with the date to `CHANGELOG.md`. The check called `build` builds the package and tries it, without uploading it. Merge when everything is green.
2. Wait until the checks on `main` are green too.
3. On GitHub, open [a new release](https://github.com/taimkhalil376/VAAF/releases/new):
   - "Choose a tag": type `v` and the version, such as `v2.0.0`, and pick "Create new tag on publish". The target is `main`.
   - Title: `VAAF 2.0.0`. Description: the entry from `CHANGELOG.md`.
   - Click "Publish release". **This is the step that uploads.**
4. Watch the workflow "Release" under [Actions](https://github.com/taimkhalil376/VAAF/actions). It takes a few minutes.
5. Look at [pypi.org/project/vaaf](https://pypi.org/project/vaaf/), and try it in a new folder:

   ```bash
   python -m venv try
   try/bin/python -m pip install vaaf        # Windows: try\Scripts\python -m pip install vaaf
   try/bin/vaaf --version                    # Windows: try\Scripts\vaaf --version
   ```

## If the upload fails

Nothing was published then. Usually one of the five values on PyPI does not match. Correct it, open the failed run under Actions, and choose "Re-run failed jobs". If the tag does not match the version in `pyproject.toml`, delete the release and the tag, and start again at step 3.

## Worth setting once on GitHub

- **Require green checks before merging into `main`:** Settings, Rules, Rulesets, new branch ruleset for `main`, "Require status checks to pass", with `verification` and the three `tests`. Until then, GitHub lets you merge before they have finished.
- **The description of the repository** is still the one of the action firewall. Suggestion: "A firewall for teams of AI agents: keeps secrets from leaking through Claude Code and the Claude Agent SDK."
