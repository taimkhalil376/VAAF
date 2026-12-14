"""
The policy shipped in policies/default.json must always be valid, and the
example demo must run against it. Nothing else in the suite loads these
files, which is how an invalid default policy once slipped through.
"""

import json
from pathlib import Path

from src.VAAF.service import FirewallService
from src.VAAF.validator import validate_policy

ROOT = Path(__file__).resolve().parents[1]


def load_default_policy() -> dict:
    return json.loads((ROOT / "policies" / "default.json").read_text(encoding="utf-8"))


def test_default_policy_is_valid():
    assert validate_policy(load_default_policy()) is True


def test_default_policy_builds_a_service():
    FirewallService(load_default_policy())


def test_demo_runs_end_to_end(tmp_path, monkeypatch, capsys):
    from examples import basic_demo

    monkeypatch.chdir(tmp_path)          # the demo writes audit.jsonl to the working directory

    basic_demo.main()

    output = capsys.readouterr().out
    assert "exactly one" in output.lower()