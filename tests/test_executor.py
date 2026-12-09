import pytest

from src.VAAF.models import Action
from src.VAAF.executor import execute_action


def test_successful_read():
    action = Action("read_file", {"path": "public.txt"})

    assert execute_action(action) == "this is public information"


def test_nonexistent_file():
    action = Action("read_file", {"path": "missing.txt"})

    with pytest.raises(FileNotFoundError):
        execute_action(action)


def test_unknown_tool():
    action = Action("unknown_tool", {})

    with pytest.raises(ValueError):
        execute_action(action)


def test_missing_arguments():
    action = Action("read_file", {})

    with pytest.raises(TypeError):
        execute_action(action)