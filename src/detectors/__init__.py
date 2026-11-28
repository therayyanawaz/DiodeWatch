"""Rule-based threat detectors.

Each module evaluates one window shape: DDoS, slow-rate DoS, scan, or exfil.
`rules.run_rules` returns evidence-rich `Alert` objects. Thresholds live in
docs/rules.md.
"""
from .base import Rule
from .ddos import DDoSRule
from .exfil import ExfilRule
from .rules import DEFAULT_RULES, make_rules, run_rules
from .scan import ScanRule
from .slowdos import SlowDoSRule
from .window import WindowFrames, build_windows

__all__ = [
    "DEFAULT_RULES",
    "DDoSRule",
    "ExfilRule",
    "Rule",
    "ScanRule",
    "SlowDoSRule",
    "WindowFrames",
    "build_windows",
    "make_rules",
    "run_rules",
]
