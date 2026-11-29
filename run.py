#!/usr/bin/env python3
"""One launcher for DiodeWatch: a prepared web surface or a headless CLI run.

Usage:
    python run.py web [--ui dashboard|wall] [--port N] [--no-browser] [--offline]
    python run.py cli [--db PATH] [--offline]
    python run.py                         # interactive choice

The launcher checks the virtual environment, repairs it through setup when
needed, restores the deterministic demo pack and pinned model artifacts, then
starts exactly one surface. Both paths see the same prepared state, so a web
demo and a CLI rehearsal cannot drift apart before they start.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
IS_WINDOWS = os.name == "nt"
DEFAULT_PORTS = {"dashboard": 8501, "wall": 8530}
REQUIRED_IMPORTS = (
    "pandas",
    "numpy",
    "sklearn",
    "lightgbm",
    "scapy",
    "streamlit",
    "fastapi",
    "pyarrow",
)


class LaunchError(RuntimeError):
    """A problem the launcher can explain without a traceback."""


def say(message: str) -> None:
    print(f"\n==> {message}", flush=True)


def ok(message: str) -> None:
    print(f"  - {message}", flush=True)


def warn(message: str) -> None:
    print(f"  ! {message}", flush=True)


def fail(message: str) -> None:
    print(f"  x {message}", file=sys.stderr, flush=True)


def venv_python() -> Path:
    """Return the repository-local interpreter, whether or not it exists."""
    if IS_WINDOWS:
        return ROOT / ".venv" / "Scripts" / "python.exe"
    return ROOT / ".venv" / "bin" / "python"


def setup_command(offline: bool) -> list[str]:
    """Build the platform setup command using paths relative to the repo."""
    if IS_WINDOWS:
        command = ["cmd", "/c", r"setup\setup.bat"]
    else:
        command = ["bash", "setup/setup.sh"]
    if offline:
        command.append("--offline")
    return command


def environment_ok(python: Path) -> bool:
    """Check the imports the web and CLI surfaces actually need."""
    code = (
        "import importlib.util as u, sys; "
        f"missing = [m for m in {REQUIRED_IMPORTS!r} "
        "if u.find_spec(m) is None]; "
        "sys.exit(1 if missing else 0)"
    )
    result = subprocess.run(
        [str(python), "-c", code],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode == 0


def ensure_environment(offline: bool) -> Path:
    """Return a usable venv Python, running setup once when needed."""
    python = venv_python()
    if python.exists() and environment_ok(python):
        ok(f"environment: {python.relative_to(ROOT)}")
        return python

    if python.exists():
        warn("environment is incomplete, running setup")
    else:
        say("environment missing, running setup")

    result = subprocess.run(setup_command(offline), cwd=ROOT, check=False)
    if result.returncode != 0:
        raise LaunchError("setup failed; fix the error above and re-run")
    if not python.exists():
        raise LaunchError(f"setup finished without creating {python}")
    if not environment_ok(python):
        raise LaunchError("setup finished but required imports are still missing")
    ok(f"environment: {python.relative_to(ROOT)}")
    return python


def _run_quiet(command: list[str], label: str) -> None:
    """Run a deterministic generator, surfacing its output only on failure."""
    result = subprocess.run(
        command, cwd=ROOT, capture_output=True, text=True, check=False
    )
    if result.returncode == 0:
        return
    if result.stdout:
        print(result.stdout, end="")
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    raise LaunchError(f"{label} failed with exit code {result.returncode}")


def ensure_demo_pack(python: Path) -> None:
    manifest = ROOT / "data" / "pcaps" / "pack" / "pack_manifest.json"
    if manifest.exists():
        ok("demo pack present")
        return
    say("generating deterministic demo pack")
    _run_quiet(
        [str(python), "scripts/generators/make_demo_pack.py"],
        "demo pack generation",
    )
    ok("demo pack generated (six scenarios)")


def ensure_demo_pcap(python: Path) -> None:
    pcap = ROOT / "data" / "pcaps" / "demo_threats.pcap"
    if pcap.exists():
        ok("demo capture present")
        return
    say("generating deterministic demo capture")
    _run_quiet(
        [str(python), "scripts/generators/make_demo_pcap.py"],
        "demo capture generation",
    )
    ok("demo capture generated")


def ensure_models() -> None:
    """Restore missing pinned artifacts without overwriting local models."""
    models = ROOT / "models"
    pinned = ROOT / "docs" / "evaluation" / "models"
    models.mkdir(exist_ok=True)
    copied = 0
    for source in pinned.iterdir() if pinned.exists() else ():
        if source.suffix.lower() not in {".joblib", ".json"}:
            continue
        target = models / source.name
        if not target.exists():
            shutil.copy2(source, target)
            copied += 1
    if copied:
        ok(f"restored {copied} pinned model artifact(s)")
    elif any(models.glob("*.joblib")):
        ok("pinned models present")
    else:
        warn("models/ is empty; rule detectors work, ML channels stay silent")


def prepare_demo(python: Path) -> None:
    """Give every surface the same pack, capture, and model artifacts."""
    ensure_demo_pack(python)
    ensure_demo_pcap(python)
    ensure_models()


def has_models() -> bool:
    return any((ROOT / "models").glob("*.joblib"))


def _open_browser(url: str) -> None:
    try:
        webbrowser.open(url)
    except (webbrowser.Error, OSError):
        pass


def open_browser_later(url: str) -> None:
    """Open once the local server has had a moment to bind."""
    timer = threading.Timer(1.5, _open_browser, args=(url,))
    timer.daemon = True
    timer.start()


def run_web(args: argparse.Namespace) -> int:
    port = args.port or DEFAULT_PORTS[args.ui]
    python = ensure_environment(args.offline)
    prepare_demo(python)

    url = f"http://localhost:{port}"
    environment = os.environ.copy()
    if args.ui == "dashboard":
        label = "analyst dashboard"
        command = [
            str(python), "-m", "streamlit", "run", "apps/dashboard/app.py",
            "--server.port", str(port),
            "--server.address", "127.0.0.1",
            "--server.headless", "true",
        ]
        environment["DIODE_DASHBOARD_ALLOW_ANONYMOUS"] = "1"
    else:
        label = "Mission Control wall"
        command = [
            str(python), "-m", "apps.mission_control.server",
            "--port", str(port),
            "--host", "127.0.0.1",
        ]

    say(f"starting {label} on {url}")
    if args.no_browser:
        ok("browser auto-open disabled")
    else:
        open_browser_later(url)
    ok("press Ctrl-C to stop")
    try:
        return subprocess.run(command, cwd=ROOT, env=environment, check=False).returncode
    except OSError as exc:
        raise LaunchError(f"could not start {label}: {exc}") from exc


def run_cli(args: argparse.Namespace) -> int:
    python = ensure_environment(args.offline)
    prepare_demo(python)
    if not has_models():
        raise LaunchError(
            "CLI rehearsal needs model artifacts; restore docs/evaluation/models/ "
            "or run setup first"
        )

    command = [str(python), "scripts/checks/rehearse_demo.py"]
    if args.db is not None:
        command.extend(["--db", os.fspath(args.db)])
    say("running headless CLI rehearsal")
    ok("exit 0 means the demo path is GO")
    try:
        return subprocess.run(command, cwd=ROOT, check=False).returncode
    except OSError as exc:
        raise LaunchError(f"could not start CLI rehearsal: {exc}") from exc


def port_number(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be an integer") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python run.py",
        description="DiodeWatch launcher: one prepared web surface or a headless CLI run.",
        epilog=(
            "examples:\n"
            "  python run.py web                 # analyst dashboard on :8501\n"
            "  python run.py web --ui wall       # Mission Control wall on :8530\n"
            "  python run.py web --port 8510     # choose a port\n"
            "  python run.py cli                 # headless rehearsal\n"
            "  python run.py cli --db data/demo.db\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="mode", metavar="{web,cli}")

    web = subparsers.add_parser("web", help="start one local web surface")
    web.add_argument(
        "--ui",
        choices=("dashboard", "wall"),
        default="dashboard",
        help="dashboard (Streamlit, :8501) or wall (Mission Control, :8530)",
    )
    web.add_argument("--port", type=port_number, default=None,
                     help="override the surface default port")
    web.add_argument("--no-browser", action="store_true",
                     help="do not auto-open the browser")
    web.add_argument("--offline", action="store_true",
                     help="install from setup/wheels/ if setup is needed")

    cli = subparsers.add_parser("cli", help="run the headless rehearsal")
    cli.add_argument("--db", type=Path, default=None,
                     help="rehearsal database path (default: data/demo_rehearsal.db)")
    cli.add_argument("--offline", action="store_true",
                     help="install from setup/wheels/ if setup is needed")
    return parser


def interactive(parser: argparse.ArgumentParser) -> argparse.Namespace | None:
    print("DiodeWatch launcher")
    print("  1) Web - analyst dashboard (Streamlit, :8501)")
    print("  2) Web - Mission Control wall (:8530)")
    print("  3) CLI - headless rehearsal")
    choices = {
        "1": ["web"],
        "2": ["web", "--ui", "wall"],
        "3": ["cli"],
        "web": ["web"],
        "dashboard": ["web"],
        "wall": ["web", "--ui", "wall"],
        "mission": ["web", "--ui", "wall"],
        "cli": ["cli"],
        "rehearsal": ["cli"],
    }
    while True:
        try:
            answer = input("Choose [1]: ").strip().lower() or "1"
        except EOFError:
            print()
            parser.print_help()
            return None
        if answer in {"q", "quit", "exit"}:
            return None
        if answer in choices:
            return parser.parse_args(choices[answer])
        print("Enter 1, 2, 3, or q.")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.mode is None:
            if not sys.stdin.isatty():
                parser.print_help()
                return 2
            args = interactive(parser)
            if args is None:
                return 2

        if args.mode == "web":
            return run_web(args)
        return run_cli(args)
    except LaunchError as exc:
        fail(str(exc))
        return 1
    except KeyboardInterrupt:
        print()
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
