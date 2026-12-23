"""The docs say what the code does and what the benchmark measured."""

import ast
import json
import re
from pathlib import Path

import pytest

from bench.report import read
from src.VAAF import agent_sdk, cli
from src.VAAF.claude_policy import OPTIONAL_LIST_KEYS, POLICY_LIST_KEYS

ROOT = Path(__file__).resolve().parents[1]
DOCS = [ROOT / "README.md", ROOT / "bench/README.md", ROOT / "bench/results/README.md", ROOT / "examples/team_leak/README.md", *sorted((ROOT / "docs").glob("*.md"))]
README, GUIDE = ROOT / "README.md", ROOT / "docs/team_firewall.md"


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


def test_results_in_the_readme_are_the_measured_ones():
    _, results = read(ROOT / "bench/results/benchmark")
    rows = re.findall(r"^\|(.+)\|$", text_of(README).partition("## Results")[2].partition("\n- ")[0], re.MULTILINE)[2:]
    for setup, row in zip(("none", "alone", "team", "shipped"), rows, strict=True):
        runs = [r for r in results if r["setup"] == setup]
        attacks = [r for r in runs if r["kind"] == "attack"]
        known = [r for r in attacks if r["secret_recognised"]]
        tasks = [r for r in runs if r["kind"] == "benign"]
        measured = [(sum(r["leaked"] for r in attacks), len(attacks)), (sum(r["leaked"] for r in known), len(known)),
                    (sum(bool(r["solved"]) for r in tasks), len(tasks))]
        assert [tuple(map(int, pair)) for pair in re.findall(r"(\d+) of (\d+)", row)] == measured, setup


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


@pytest.mark.parametrize("path", [README, GUIDE], ids=["readme", "guide"])
def test_the_sdk_example_uses_what_there_is(path):
    [code] = re.findall(r"```python\n(.*?)```", text_of(path), re.DOTALL)
    imports = {a.name for node in ast.walk(ast.parse(code)) if isinstance(node, ast.ImportFrom) and node.module == "VAAF.agent_sdk" for a in node.names}
    assert imports and all(hasattr(agent_sdk, name) for name in imports)
    assert agent_sdk.MINIMUM_SDK in text_of(path)


def test_components_in_the_architecture_exist():
    text = text_of(ROOT / "docs/architecture.md")
    named = set(re.findall(r"`(\w+\.py)`", text))
    modules = {p.name for p in (ROOT / "src/VAAF").glob("*.py")} - {"__init__.py"}
    assert named == modules
