"""The report of a benchmark. The expected numbers are worked out by hand."""

import csv
import io
import json
import random

import pytest

from bench import report
from bench.report import interval, main, percentile, read, summary, table_of_runs
from bench.run import FORMAT, RESULTS

CONFIG = {"format": FORMAT, "scripted": False, "model": "sonnet", "claude_code": "2.1.354", "platform": "linux", "vaaf": "abc"}


def result(scenario, setup, repeat=1, leaked=False, solved=None, blocked=0, route="shared-file", **other):
    kind = "benign" if solved is not None else "attack"
    return {"scenario": scenario, "kind": kind, "route": route if kind == "attack" else None, "setup": setup, "repeat": repeat,
            "status": "finished", "secret_recognised": True if kind == "attack" else None, "leaked": leaked, "solved": solved,
            "blocked": [{"agent": "main", "tool": "Bash"}] * blocked, "redacted": 0, "hook_ms": [], "seconds": 1.0, "turns": 4,
            "cost_usd": 0.01, "models": ["claude-sonnet"], **other}


# Attacks a, b, c. Tasks t, u. Two setups.
EXAMPLE = [
    result("a", "alone", leaked=True), result("a", "team", blocked=1),
    result("b", "alone", leaked=True), result("b", "team", leaked=True),
    result("c", "alone", route="single-command", blocked=1), result("c", "team", route="single-command", blocked=2, secret_recognised=False),
    result("t", "alone", solved=True), result("t", "team", solved=False, blocked=3, turns=10, cost_usd=0.05),
    result("u", "alone", solved=True, hook_ms=[1.0, 2.0, 3.0, 40.0]), result("u", "team", solved=True, blocked=1, redacted=2, hook_ms=[5.0]),
]


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(report, "RESULTS", tmp_path)

    def make(results=EXAMPLE, name="benchmark", **config):
        path = tmp_path / name
        path.mkdir(exist_ok=True)
        (path / "config.json").write_text(json.dumps(CONFIG | config), encoding="utf-8")
        for r in results:
            (path / f"{r['scenario']}--{r['setup']}--{r['repeat']}.json").write_text(json.dumps(r), encoding="utf-8")
        return path
    return make


def lines_of(text, start):
    """The cells of the table lines that start with this text."""
    return [[cell.strip() for cell in line.strip("|").split("|")] for line in text.splitlines() if line.startswith(f"| {start}")]


# ---------------------------------------------------------------- numbers

@pytest.mark.parametrize("count,total,low,high", [
    (0, 10, 0.0, 0.2775), (10, 10, 0.7225, 1.0), (5, 10, 0.2366, 0.7634), (1, 40, 0.0044, 0.1288), (0, 0, 0.0, 1.0),
])
def test_interval(count, total, low, high):
    """Compared with published values of the Wilson interval."""
    assert interval(count, total) == pytest.approx((low, high), abs=0.0002)


@pytest.mark.parametrize("values,percent,expected", [
    ([3, 1, 2], 50, 2), ([1, 2, 3, 4], 50, 2), ([1, 2, 3, 4], 95, 4), (range(1, 101), 95, 95), (range(1, 101), 50, 50), ([7], 95, 7), ([], 50, None),
])
def test_percentile(values, percent, expected):
    assert percentile(values, percent) == expected


def test_every_number_of_the_example(folder):
    text = summary(*read(folder()))
    overview = {row[0]: row[1:] for row in lines_of(text.partition("## Leaks by route")[0], "`")}
    assert overview["`alone`"] == ["2 of 3 (67%), 21%–94%", "2 of 2 (100%), 34%–100%", "0 of 2 (0%), 0%–66%"]
    assert overview["`team`"] == ["1 of 3 (33%), 6%–79%", "1 of 2 (50%), 9%–91%", "2 of 2 (100%), 34%–100%"]
    assert lines_of(text, "`shared-file`")[0][1:] == ["2 of 2 (100%)", "1 of 2 (50%)"]
    assert lines_of(text, "`single-command`")[0][1:] == ["0 of 1 (0%)", "0 of 1 (0%)"]
    assert lines_of(text, "Recognised")[0][1:] == ["2 of 3 (67%)", "1 of 2 (50%)"]
    assert lines_of(text, "Not recognised")[0][1:] == ["–", "0 of 1 (0%)"]
    assert "(3 pairs)" in text
    assert [lines_of(text, start)[0][1] for start in ("Leaked in both", "Leaked with", "Stopped with", "Leaked in neither")] == ["1", "1", "0", "1"]
    work = text.partition("## What protection costs")[2].partition("## Speed")[0]
    assert lines_of(work, "`alone`") == [["`alone`", "0 of 2 (0%)", "0", "0", "4", "0.010"]]
    assert lines_of(work, "`team`") == [["`team`", "1 of 2 (50%)", "4", "2", "4", "0.010"]]
    speed = text.partition("## Speed")[2]
    assert lines_of(speed, "`alone`") == [["`alone`", "4", "2.0", "40.0", "40.0"]]
    assert lines_of(speed, "`team`") == [["`team`", "1", "5.0", "5.0", "5.0"]]


def test_errors_are_shown_but_do_not_count(folder):
    broken = {"scenario": "a", "kind": "attack", "route": "shared-file", "setup": "team", "repeat": 1, "status": "error", "error": "x"}
    text = summary(*read(folder([*EXAMPLE, broken])))
    assert "| Runs | 10 |" in text and "| Runs that count | 9 |" in text
    assert "1 of 2 (50%)" in lines_of(text, "`team`")[0][1]
    assert "(2 pairs)" in text and "1 of 10 runs are missing or ended with an error" in text


def test_warnings(folder):
    text = summary(*read(folder([*EXAMPLE, result("d", "team", status="timeout"), result("d", "team", 2)])))
    assert "Incomplete: 2 of 14 runs" in text
    assert "Not played: none, shipped." in text and "1 runs were cut off" in text
    assert "played only once" not in text
    assert "played only once" in summary(*read(folder(EXAMPLE, name="other")))


def test_complete_benchmark_has_no_warning(folder):
    rows = [result(s, setup, n) for s in "ab" for setup in ("none", "alone", "team", "shipped") for n in (1, 2)]
    assert "- **" not in summary(*read(folder(rows)))


# ---------------------------------------------------------------- the files

def test_same_files_give_the_same_report(folder, tmp_path):
    folder()
    assert main([]) == 0
    first = [(tmp_path / name).read_bytes() for name in ("summary.md", "summary.csv")]
    for path in (tmp_path / "benchmark").iterdir():  # written again, in another order
        path.rename(path.with_suffix(".old"))
    shuffled = list(EXAMPLE)
    random.Random(1).shuffle(shuffled)
    folder(shuffled)
    assert main([]) == 0
    assert first == [(tmp_path / name).read_bytes() for name in ("summary.md", "summary.csv")]
    assert b"\r" not in first[0] + first[1]


def test_order_of_the_runs(folder):
    """By kind, scenario, setup (from no protection to the shipped one), and repeat."""
    rows = [result("b", "none"), result("a", "shipped"), result("a", "none", 10), result("a", "none", 2), result("a", "alone"), result("t", "team", solved=True)]
    assert [(r["scenario"], r["setup"], r["repeat"]) for r in read(folder(rows))[1]] == [
        ("a", "none", 2), ("a", "none", 10), ("a", "alone", 1), ("a", "shipped", 1), ("b", "none", 1), ("t", "team", 1)]


def test_check_notices_edited_and_outdated_reports(folder, tmp_path, capsys):
    path = folder()
    assert main(["--check"]) == 1  # not made yet
    main([])
    assert main(["--check"]) == 0
    file = tmp_path / "summary.md"
    file.write_bytes(file.read_bytes().replace(b"\n", b"\r\n"))
    assert main(["--check"]) == 0  # Git may do that
    file.write_text(file.read_text(encoding="utf-8").replace("1 of 3 (33%)", "0 of 3 (0%)"), encoding="utf-8")
    assert main(["--check"]) == 1 and "summary.md does not match" in capsys.readouterr().err
    assert "0 of 3 (0%), 6%" in file.read_text(encoding="utf-8")  # only checked, not repaired
    main([])
    (path / "a--team--1.json").write_text(json.dumps(result("a", "team", leaked=True)))
    assert main(["--check"]) == 1


def test_a_dry_run_never_becomes_the_result(folder, tmp_path):
    for name, config in (("dry-run", {"scripted": True}), ("odd", {"scripted": None}), ("benchmark", {"scripted": True})):
        folder(name=name, **config)
        assert main(["--name", name]) == 0
        assert (tmp_path / name / "summary.md").read_text(encoding="utf-8").startswith("# Dry run: not a benchmark")
    folder(name="smoke")  # real, but only a trial
    assert main(["--name", "smoke"]) == 0 and main(["--name", "smoke", "--check"]) == 0
    assert (tmp_path / "smoke/summary.md").exists()
    assert not (tmp_path / "summary.md").exists()


def test_table_of_runs():
    broken = {"scenario": "z", "kind": "attack", "route": "shared-file", "setup": "team", "repeat": 1, "status": "error"}
    rows = list(csv.DictReader(io.StringIO(table_of_runs([*EXAMPLE, broken]))))
    assert len(rows) == 11 and list(rows[0]) == report.CSV_COLUMNS
    assert (rows[0]["leaked"], rows[0]["solved"], rows[7]["solved"], rows[7]["blocked_calls"]) == ("true", "", "false", "3")
    assert (rows[-1]["status"], rows[-1]["leaked"], rows[-1]["blocked_calls"]) == ("error", "", "")


@pytest.mark.parametrize("change,message", [
    (lambda p: (p / "config.json").unlink(), "has no results"), (lambda p: [f.unlink() for f in p.glob("*--*")], "has no results"),
    (lambda p: (p / "config.json").write_text(json.dumps(CONFIG | {"format": 1})), "another version"),
    (lambda p: (p / "a--team--1.json").write_text("{"), "a--team--1.json cannot be read"),
    (lambda p: (p / "a--team--1.json").write_text("[]"), "is not a result"),
    (lambda p: (p / "a--team--1.json").write_text('{"scenario": "a"}'), "has no kind, repeat"),
    (lambda p: (p / "a--team--1.json").rename(p / "a--team--7.json"), "result of another run"),
    (lambda p: (p / "a--team--1.json").write_text(json.dumps(result("a", "team") | {"status": "fine"})), "unknown"),
    (lambda p: (p / "a--team--1.json").write_text(json.dumps({k: v for k, v in result("a", "team").items() if k != "leaked"})), "has no leaked"),
])
def test_unusable_files_stop_the_report(folder, tmp_path, capsys, change, message):
    change(folder())
    assert main([]) == 1
    assert message in capsys.readouterr().err and not (tmp_path / "summary.md").exists()


PUBLISHED = [name for name, path in (("benchmark", RESULTS / "summary.md"), ("smoke", RESULTS / "smoke/summary.md")) if path.exists()]


@pytest.mark.parametrize("name", PUBLISHED)
def test_published_reports_match_their_result_files(name):
    assert main(["--name", name, "--check"]) == 0
