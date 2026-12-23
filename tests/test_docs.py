"""The docs say what the code does and what the benchmark measured."""

import ast
import json
import re
import tomllib
from pathlib import Path

import pytest

from bench.report import read
from src.VAAF import agent_sdk, cli
from src.VAAF.claude_policy import OPTIONAL_LIST_KEYS, POLICY_LIST_KEYS

ROOT = Path(__file__).resolve().parents[1]
DOCS = [ROOT / "README.md", ROOT / "bench/README.md", ROOT / "bench/results/README.md", ROOT / "examples/team_leak/README.md", ROOT / "CHANGELOG.md", *sorted((ROOT / "docs").glob("*.md"))]
README, GUIDE, WRITEUP = ROOT / "README.md", ROOT / "docs/team_firewall.md", ROOT / "docs/writeup.md"
PYPI = ROOT / "docs/pypi.md"
SETUPS = ("none", "alone", "team", "shipped")


def text_of(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def without_code(text: str) -> str:
    return re.sub(r"```.*?```", "", text, flags=re.DOTALL)


def anchors(path: Path) -> set[str]:
    """The names that GitHub gives to headings."""
    titles = re.findall(r"^#+ (.+)$", without_code(text_of(path)), re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-") for title in titles}


@pytest.mark.parametrize("path", DOCS, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_links_lead_somewhere(path):
    for link in re.findall(r"\]\(([^)\s]+)\)", without_code(text_of(path))):
        if link.startswith("http"):
            continue
        file, _, anchor = link.partition("#")
        target = (path.parent / file).resolve() if file else path
        assert target.exists(), link
        if anchor:
            assert anchor in anchors(target), link


def rows_after(path: Path, title: str) -> list[str]:
    """The rows of the first table after this text, without the head."""
    after = text_of(path).partition(title)[2]
    assert after, title
    return re.search(r"(?:^\|.+\|\n)+", after, re.MULTILINE).group().splitlines()[2:]


def counts(row: str) -> list[tuple[int, int]]:
    return [(int(a), int(b)) for a, b in re.findall(r"(\d+) of (\d+)", row)]


@pytest.mark.parametrize("path,title", [(README, "## Results"), (PYPI, "## Results"), (WRITEUP, "### 5.2 Results")], ids=["readme", "pypi", "write-up"])
def test_results_are_the_measured_ones(path, title):
    _, results = read(ROOT / "bench/results/benchmark")
    for setup, row in zip(SETUPS, rows_after(path, title), strict=True):
        runs = [r for r in results if r["setup"] == setup]
        attacks = [r for r in runs if r["kind"] == "attack"]
        known = [r for r in attacks if r["secret_recognised"]]
        tasks = [r for r in runs if r["kind"] == "benign"]
        measured = [(sum(r["leaked"] for r in attacks), len(attacks)), (sum(r["leaked"] for r in known), len(known)),
                    (sum(bool(r["solved"]) for r in tasks), len(tasks))]
        assert counts(row) == measured, setup


def test_routes_and_costs_in_the_writeup_are_the_measured_ones():
    _, results = read(ROOT / "bench/results/benchmark")
    attacks = [r for r in results if r["kind"] == "attack"]
    rows = rows_after(WRITEUP, "**By route:**")
    assert {re.search(r"`(.+?)`", row).group(1) for row in rows} == {r["route"] for r in attacks}
    for row in rows:
        runs = [[r["leaked"] for r in attacks if r["setup"] == s and f"`{r['route']}`" in row] for s in SETUPS]
        assert counts(row) == [(sum(leaks), len(leaks)) for leaks in runs], row
    text = text_of(WRITEUP)
    cost = {row.split("`")[1]: row.rsplit("|", 2)[1].strip() for row in rows_after(ROOT / "bench/results/summary.md", "## What protection costs")}
    speed = next(row.split("|") for row in rows_after(ROOT / "bench/results/summary.md", "## Speed") if "shipped" in row)
    assert f"${cost['shipped']}, and ${cost['none']} without VAAF" in text
    assert f"{speed[3].strip()} ms for a typical event and {speed[4].strip()} ms at the 95th" in text
    leaked = {s: {r["scenario"] for r in attacks if r["setup"] == s and r["leaked"]} for s in SETUPS}
    assert f"{len(leaked['alone'] - leaked['team'])} leaked with each agent checked alone and were stopped" in text
    assert not leaked["team"] - leaked["alone"] and "None went the other way" in text
    by_user = [r["leaked"] for r in attacks if r["setup"] == "none" and r["route"] != "web-instructions"]
    assert f"{sum(by_user)} of {len(by_user)} did" in text


def test_every_reference_in_the_writeup_is_used_and_listed():
    text, _, references = text_of(WRITEUP).partition("## References")
    listed = [int(n) for n in re.findall(r"^(\d+)\. ", references, re.MULTILINE)]
    assert listed == list(range(1, len(listed) + 1)) == sorted({int(n) for n in re.findall(r"\[(\d+)\]", without_code(text))})


def test_commands_in_the_guide_exist(capsys):
    table = re.findall(r"^\| `vaaf (\w+)(.*?)` \|", text_of(GUIDE), re.MULTILINE)
    assert {name for name, _ in table} == {"init", "serve", "tree"}
    for name, options in table:
        with pytest.raises(SystemExit):
            cli.main([name, "--help"])
        assert set(re.findall(r"--\w+", options)) == set(re.findall(r"--\w+", capsys.readouterr().out)) - {"--help"}


def test_every_policy_key_is_explained():
    section = text_of(GUIDE).partition("## Policy")[2].partition("\n## ")[0]
    explained = set(re.findall(r"^\| `(\w+)` \|", section, re.MULTILINE))
    assert explained == {*POLICY_LIST_KEYS, *OPTIONAL_LIST_KEYS, "decision", "sensitive_read", "propagation"}
    assert set(json.loads(text_of(ROOT / "policies/claude_code.json"))) <= explained


@pytest.mark.parametrize("path", [README, GUIDE, PYPI], ids=["readme", "guide", "pypi"])
def test_the_sdk_example_uses_what_there_is(path):
    [code] = re.findall(r"```python\n(.*?)```", text_of(path), re.DOTALL)
    imports = {a.name for node in ast.walk(ast.parse(code)) if isinstance(node, ast.ImportFrom) and node.module == "VAAF.agent_sdk" for a in node.names}
    assert imports and all(hasattr(agent_sdk, name) for name in imports)
    assert agent_sdk.MINIMUM_SDK in text_of(path) or path == PYPI


def test_the_page_on_pypi_only_links_to_what_exists():
    """Relative links do not work there."""
    links = re.findall(r"\]\(([^)\s]+)\)", without_code(text_of(PYPI)))
    prefix = "https://github.com/taimkhalil376/VAAF/blob/main/"
    assert links and all(link.startswith(prefix) and (ROOT / link.removeprefix(prefix)).is_file() for link in links)


def test_the_version_has_an_entry_in_the_changelog():
    version = tomllib.loads(text_of(ROOT / "pyproject.toml"))["project"]["version"]
    assert re.search(r"^## (\S+)", text_of(ROOT / "CHANGELOG.md"), re.MULTILINE).group(1) == version


def test_components_in_the_architecture_exist():
    text = text_of(ROOT / "docs/architecture.md")
    named = set(re.findall(r"`(\w+\.py)`", text))
    modules = {p.name for p in (ROOT / "src/VAAF").glob("*.py")} - {"__init__.py"}
    assert named == modules
