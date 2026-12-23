"""The `vaaf` command.

    vaaf init [--enforce]     connect a Claude Code project to VAAF
    vaaf serve [--enforce]    run VAAF for Claude Code hooks
    vaaf tree [LOG]           show who started whom, and what was blocked
"""

import argparse
import json
import os
import sys
from importlib import metadata, resources
from pathlib import Path

from .agent_tree import render
from .claude_firewall import ClaudeTeamFirewall
from .claude_settings import DEFAULT_PORT, TOKEN_VARIABLE, SettingsError, install
from .claude_state import StoreBusy

DEFAULT_LOG = "vaaf_hook_events.jsonl"
MIN_TOKEN_LENGTH = 16

# `vaaf serve` only answers hooks. The general API shares the app, so it is closed.
DENY_EVERYTHING = {
    "allowed_tools": [], "blocked_tools": [], "approval_required": [], "default_decision": "DENY",
    "sensitive_arg": [], "restricted_after_sensitive_access": [], "effectful_tools": [], "argument_rules": {},
}


def shipped_policy() -> dict:
    text = resources.files(__package__).joinpath("policies/claude_code.json").read_text(encoding="utf-8")
    return json.loads(text)


def default_state_path() -> Path:
    """Outside the project, where an agent has no reason to touch it."""
    if os.environ.get("VAAF_STATE"):
        return Path(os.environ["VAAF_STATE"])
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    else:
        base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    return base / "vaaf" / "state.db"


def token_help() -> str:
    make = "import secrets; print(secrets.token_urlsafe(32))"
    if os.name == "nt":
        return f'  $env:{TOKEN_VARIABLE} = python -c "{make}"'
    return f"  export {TOKEN_VARIABLE}=\"$(python -c '{make}')\""


def init(args) -> None:
    try:
        path, backup, changed = install(args.project, args.enforce, args.port)
    except SettingsError as error:
        sys.exit(f"vaaf: {error}")
    mode = "enforcing" if args.enforce else "log only"
    print(f"{path} {'now has' if changed else 'already has'} VAAF's hooks ({mode}).")
    if backup:
        print(f"Your previous settings are in {backup.name}, in the same folder.")
    if json.loads(path.read_text(encoding="utf-8-sig")).get("disableAllHooks") is True:
        print('Warning: "disableAllHooks" is on in this file, so Claude Code will not call VAAF.')
    serve_command = "vaaf serve" + (" --enforce" if args.enforce else "")
    if args.port != DEFAULT_PORT:
        serve_command += f" --port {args.port}"
    print(f"\nNext:\n1. Set a token:\n{token_help()}\n2. In that terminal, run:\n  {serve_command}\n"
          f"3. Start Claude Code in this project from a terminal with the same {TOKEN_VARIABLE}.")
    if args.enforce:
        print("\nWhile VAAF is not running, or the token differs, Claude Code cannot use any tool in this project.\n"
              "This needs Claude Code 2.1.295 or later; older versions carry on without VAAF.")


def serve(args) -> None:
    token = os.environ.get(TOKEN_VARIABLE, "")
    if len(token) < MIN_TOKEN_LENGTH:
        sys.exit(f"vaaf: set {TOKEN_VARIABLE} to a random value of at least {MIN_TOKEN_LENGTH} characters:\n{token_help()}")
    if (args.policy or args.state) and not args.enforce:
        sys.exit("vaaf: --policy and --state only have an effect together with --enforce")

    firewall = None
    if args.enforce:
        state = args.state or default_state_path()
        try:
            policy = json.loads(args.policy.read_text(encoding="utf-8-sig")) if args.policy else shipped_policy()
            firewall = ClaudeTeamFirewall(policy, state)
            firewall.protect(Path(args.log), *([args.policy] if args.policy else []))
        except StoreBusy:
            sys.exit(f"vaaf: another `vaaf serve` is using {state}. Stop it first, or give this one its own "
                     "file with --state.")
        except (OSError, ValueError) as error:
            sys.exit(f"vaaf: cannot use the policy {args.policy}: {error}")

    # Imported here so that `vaaf init` and `vaaf tree` start quickly.
    import uvicorn

    from .api import create_app
    from .claude_hooks import HookLog
    from .service import FirewallService

    app = create_app(FirewallService(DENY_EVERYTHING), {token: "claude_code"},
                     hook_log=HookLog(args.log), claude_firewall=firewall)
    if firewall and firewall.state_problem:
        print(f"vaaf: WARNING: cannot read the saved state: {firewall.state_problem}\n"
              "VAAF does not know which agents have seen a secret, so it denies everything that can send data out.\n"
              "To start over, close every Claude Code session, move that file away and run `vaaf serve` again.",
              file=sys.stderr, flush=True)
    mode = "ENFORCING" if firewall else "log only"
    print(f"VAAF ({mode}) on http://127.0.0.1:{args.port} -> {args.log}", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")


def tree(args) -> None:
    lines, unreadable = [], 0
    try:
        with open(args.log, encoding="utf-8", errors="replace") as file:
            for line in filter(str.strip, file):
                try:
                    event = json.loads(line)
                except ValueError:
                    event = None
                if isinstance(event, dict):
                    lines.append(event)
                else:
                    unreadable += 1  # such as a line that is still being written
    except OSError as error:
        sys.exit(f"vaaf: cannot read the log: {error}")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # a console that cannot show every file name
    print(render(lines) or "The log has no events yet.")
    if unreadable:
        print(f"vaaf: skipped {unreadable} unreadable line(s)", file=sys.stderr)


def installed_version() -> str:
    try:
        return metadata.version("vaaf")
    except metadata.PackageNotFoundError:
        return "(not installed, running from a checkout)"


def port_number(text: str) -> int:
    port = int(text)
    if not 1 <= port <= 65535:
        raise ValueError
    return port


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="vaaf", description="A firewall for teams of AI agents in Claude Code.")
    parser.add_argument("--version", action="version", version=f"vaaf {installed_version()}")
    commands = parser.add_subparsers(dest="command", required=True)

    command = commands.add_parser("init", help="connect a Claude Code project to VAAF")
    command.add_argument("--enforce", action="store_true", help="block, not just log")
    command.add_argument("--project", type=Path, default=Path(), help="the project's folder (default: this one)")
    command.add_argument("--port", type=port_number, default=DEFAULT_PORT)
    command.set_defaults(run=init)

    command = commands.add_parser("serve", help="run VAAF for Claude Code hooks, on this machine only")
    command.add_argument("--enforce", action="store_true", help="block, not just log")
    command.add_argument("--policy", type=Path, help="a policy file to use instead of the built-in one")
    command.add_argument("--state", type=Path,
                         help="where to remember which agents have seen a secret (default: in your user folder)")
    command.add_argument("--port", type=port_number, default=DEFAULT_PORT)
    command.add_argument("--log", default=os.environ.get("VAAF_HOOK_LOG", DEFAULT_LOG),
                         help="where to write one line per event (default: %(default)s)")
    command.set_defaults(run=serve)

    command = commands.add_parser("tree", help="show who started whom, and what was blocked")
    command.add_argument("log", nargs="?", default=os.environ.get("VAAF_HOOK_LOG", DEFAULT_LOG))
    command.set_defaults(run=tree)

    args = parser.parse_args(argv)
    args.run(args)


if __name__ == "__main__":
    main()
