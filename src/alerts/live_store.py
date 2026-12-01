"""Write-through SQLite store for alerts shown on the live wall.

The store keeps the chain growing in batches.
Failures fall back to the in-memory ring buffer and report why; they never fabricate a chain.
"""
from __future__ import annotations

import os
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

from .calibration import DEFAULT_PATH, CalibrationPolicy
from .drift import DEFAULT_PATH as DRIFT_DEFAULT_PATH
from .drift import DriftMonitor, DriftPolicy, DriftReading
from .schema import Alert, validate_alert
from .store import AlertStore, ledger_path, verify_chain
from .watch import SessionStore, WindowResult

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = REPO_ROOT / "data" / "alerts" / "live_session.db"


def db_path() -> Path:
    """Where the live-session evidence db lives (overridable for tests)."""
    return Path(os.environ.get("DIODE_LIVE_DB", DEFAULT_DB_PATH))


class LiveEvidenceStore:
    """Ring-buffer session + persistent chain-writing sidecar."""

    def __init__(self, max_alerts: int = 5_000,
                 path: str | Path | None = None,
                 calibration: CalibrationPolicy | str | None = "auto",
                 drift: DriftPolicy | str | None = "auto",
                 ) -> None:
        self.session = SessionStore(max_alerts=max_alerts)
        self.path = Path(path) if path is not None else db_path()
        self.error: str | None = None       # degrade reason (None = healthy)
        self.rejected = 0     # alerts the schema refused, never shown, never lost
        self.abstained = 0    # alerts a calibration policy withheld on purpose
        self.drift_abstained = 0   # alerts a drift alarm withheld on purpose
        self.calibration: CalibrationPolicy | None = None
        self.calibration_error: str | None = None
        self.drift_monitor: DriftMonitor | None = None
        self.drift_error: str | None = None
        self._store: AlertStore | None = None
        self._load_calibration(calibration)
        self._load_drift(drift)
        self._open()

    def _load_calibration(self, spec: CalibrationPolicy | str | None) -> None:
        """Load the shipped policy without making persistence depend on it."""
        if spec is None:
            return
        if isinstance(spec, CalibrationPolicy):
            self.calibration = spec
            return
        env = os.environ.get("DIODE_CALIBRATION", "").strip()
        if spec == "auto":
            if env.lower() in {"off", "0", "false", "no"}:
                return
            path = Path(env) if env else DEFAULT_PATH
        else:
            path = Path(spec)
        if not path.exists():
            self.calibration_error = f"calibration artifact not found: {path}"
            return
        try:
            self.calibration = CalibrationPolicy.load(path)
        except (OSError, ValueError, TypeError, KeyError) as e:
            self.calibration_error = f"calibration artifact unreadable: {e}"

    def _load_drift(self, spec: DriftPolicy | str | None) -> None:
        """Load the drift policy; a missing artifact disables gating, not the wall."""
        if spec is None:
            return
        if isinstance(spec, DriftPolicy):
            self.drift_monitor = DriftMonitor(spec)
            return
        env = os.environ.get("DIODE_DRIFT", "").strip()
        if spec == "auto":
            if env.lower() in {"off", "0", "false", "no"}:
                return
            path = Path(env) if env else DRIFT_DEFAULT_PATH
        else:
            path = Path(spec)
        if not path.exists():
            self.drift_error = f"drift artifact not found: {path}"
            return
        try:
            self.drift_monitor = DriftMonitor(DriftPolicy.load(path))
        except (OSError, ValueError, TypeError, KeyError) as e:
            self.drift_error = f"drift artifact unreadable: {e}"

    def _open(self) -> None:
        """Open the session database and continue its evidence chain.

        A reset archives the old db and ledger together, so a normal reset never looks like a truncated chain.
        """
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if os.environ.get("DIODE_LIVE_RESET") == "1":
                self._archive()
            self._store = AlertStore(self.path, check_same_thread=False)
            self.session.prime_seen(self._store.known_alert_ids())
        except OSError as e:
            self._store = None
            self.error = f"persistent store unavailable: {e}"
        except sqlite3.DatabaseError as e:
            self._store = None
            self.error = f"existing evidence db unreadable: {e}"

    def _archive(self) -> None:
        """Move a previous session's db and ledger aside, as a pair.

        They must move together: a ledger left behind next to a fresh db would read as a truncated chain.
        A second archive in the same second gets a "-1" tag, the same tag on every half
        of the pair, so repeated launches cannot collide or split the pair.
        """
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        files = [f for p in (self.path, ledger_path(self.path))
                 for suffix in ("", "-wal", "-shm")
                 for f in (Path(str(p) + suffix),) if f.exists()]
        n = 0
        while True:
            tag = stamp if n == 0 else f"{stamp}-{n}"
            pairs = [(f, f.with_name(f"{f.stem}.{tag}{f.suffix}"))
                     for f in files]
            if all(not target.exists() for _source, target in pairs):
                break
            n += 1
        for source, target in pairs:
            source.rename(target)

    def archive(self) -> None:
        """Move this session's db and ledger aside; close the store first."""
        self._archive()

    def absorb(self, w: WindowResult) -> list[Alert]:
        """One closed window: feed the ring buffer, persist its alerts.

        Returns exactly what the wall may broadcast, deduped and schema-valid, the same objects handed to the chain.
        Previously the loop broadcast the raw window list while the store persisted a filtered subset, so an analyst could see (and photograph) an alert the chain never recorded.
        """
        fresh = self.session.take_fresh(self._valid(w.alerts))
        self.session.stats.add(w)
        shown = self._persist(fresh)
        self.session.extend(shown, w.window_start)
        return shown

    def absorb_alerts(self, alerts: list[Alert],
                      samples: list[tuple[str, Any]] | None = None
                      ) -> list[Alert]:
        """ML-channel sidecar alerts (no window counters). Returns what to show.

        `samples` are the channel's feature rows observed at the same tick; they are evaluated before the alerts so a drift alarm can withhold that tick's output.
        A sample below the policy's minimum row count is not an alarm (a two-pair demo cannot estimate PSI).
        """
        for channel, frame in samples or []:
            self.observe(channel, frame)
        fresh = self.session.take_fresh(self._valid(alerts))
        shown = self._persist(fresh)
        self.session.extend_alerts(shown)
        return shown

    def observe(self, channel: str, frame: Any) -> DriftReading | None:
        """Evaluate one channel frame, never letting a bad frame crash the wall."""
        if self.drift_monitor is None:
            return None
        try:
            return self.drift_monitor.observe(channel, frame)
        except (KeyError, TypeError, ValueError, FloatingPointError) as e:
            self.drift_error = f"drift evaluation failed for {channel}: {e}"
            return None

    def _valid(self, alerts: list[Alert]) -> list[Alert]:
        """Validate, apply drift and calibration, then return the alerts to keep.

        Validation runs before either policy so a malformed score cannot be clamped.
        The same filtered population feeds the counters, feed, and chain.
        """
        if not alerts:
            return alerts
        candidates = [a for a in alerts if not validate_alert(a)]
        self.rejected += len(alerts) - len(candidates)
        if self.drift_monitor is not None:
            kept = []
            for a in candidates:
                if self.drift_monitor.alarmed(a.detector):
                    self.drift_abstained += 1
                else:
                    kept.append(a)
            candidates = kept
        if self.calibration is not None:
            report = self.calibration.apply(candidates)
            self.abstained += report.abstained
            candidates = report.accepted
        valid = [a for a in candidates if not validate_alert(a)]
        self.rejected += len(candidates) - len(valid)
        return valid

    def _persist(self, alerts: list[Alert]) -> list[Alert]:
        """Hand a deduped, schema-valid batch to the chain; return what to show."""
        if not alerts:
            return []
        if self._store is None:
            return alerts          # ring buffer only; `evidence()` says so
        t0 = time.perf_counter()
        try:
            ins, _dup, inv = self._store.insert_many(alerts)
            if inv:                # the two validators must never diverge silently
                self.rejected += inv
            self._inserted += ins
            self._persist_ms = getattr(self, "_persist_ms", 0.0) + \
                (time.perf_counter() - t0) * 1000.0
        except Exception as e:  # noqa: BLE001, degrade, never crash the wall
            self.error = f"persistent store write failed: {e}"
            try:
                self._store.close()
            except Exception as close_err:  # noqa: BLE001, degrade, not crash
                print(f"[live-store] close after failure also failed: "
                      f"{close_err}", file=sys.stderr, flush=True)
            self._store = None
        return alerts

    @property
    def degraded(self) -> bool:
        return self._store is None

    @property
    def _inserted(self) -> int:
        return getattr(self, "_inserted_count", 0)

    @_inserted.setter
    def _inserted(self, v: int) -> None:
        self._inserted_count = v

    def evidence(self) -> dict[str, Any]:
        """Cheap per-tick counters for the wall; no chain query.

        `persisted` false means the feed is ring-buffer only.
        Rejected and abstained are counted separately so neither looks like data loss.
        """
        return {"persisted": not self.degraded, "rejected": self.rejected,
                "abstained": self.abstained,
                "calibration": (self.calibration.status if self.calibration
                                else {"available": False,
                                      "error": self.calibration_error}),
                "drift": self.drift_status(),
                "drift_abstained": self.drift_abstained,
                "error": self.error}

    def drift_status(self) -> dict[str, Any]:
        """Drift monitor state for the wall; unavailable is explicit, not silent."""
        if self.drift_monitor is None:
            return {"available": False, "error": self.drift_error}
        return self.drift_monitor.status()

    def chain(self) -> dict[str, Any]:
        """Everything /api/chain and the Metrics tab need, as measured."""
        if self.degraded:
            return {"available": False, "degraded": True,
                    "error": self.error, "links": 0, "head": None,
                    "inserted": self._inserted, "persisted": False,
                    "rejected": self.rejected, "abstained": self.abstained,
                    "drift": self.drift_status(),
                    "drift_abstained": self.drift_abstained}
        head = self._store.chain_head()
        return {
            "available": head is not None,
            "degraded": False,
            "error": None,
            "db": str(self.path),
            "links": self._store.chain_length(),
            "head": head,
            "inserted": self._inserted,
            "rejected": self.rejected,
            "abstained": self.abstained,
            "drift": self.drift_status(),
            "drift_abstained": self.drift_abstained,
            "persisted": True,
            # False = the chain is only self-consistent: no append-only ledger exists to prove the db was not rewritten or truncated.
            "anchored": self._store.ledger.exists(),
            "ledger_error": self._store.ledger_error,
            "insert_ms": round(
                getattr(self, "_persist_ms", 0.0), 2),
        }

    def probe(self, deep: bool = False) -> dict[str, Any]:
        """Read the persistent store for /api/health with a real query.

        A locked, truncated, or missing table answers `ok: false` with the reason.
        `deep` adds a full `PRAGMA quick_check`.
        """
        if self.degraded:
            return {"ok": False, "detail": self.error or "persistence unavailable"}

        def _touch() -> dict[str, Any]:
            store = self._store
            assert store is not None
            conn = store._conn
            out = {"ok": True, "alerts": int(conn.execute(
                "SELECT COUNT(*) FROM alerts").fetchone()[0]),
                "chain_links": int(store.chain_length())}
            if deep:
                out["quick_check"] = conn.execute(
                    "PRAGMA quick_check").fetchone()[0]
            return out

        try:
            return _touch()
        except Exception as e:  # noqa: BLE001, a probe must answer, not raise
            return {"ok": False, "detail": f"store probe failed: {e}"}

    def verify(self) -> dict[str, Any]:
        """Full recompute (occasional, a CLI job, not a per-poll job).

        Same result shape as `verify_chain` on every exit, including the degraded one: a caller that reads `anchored` or `alerts` must never find the key missing because persistence failed.
        """
        if self.degraded:
            return {"ok": False, "links": 0, "alerts": 0, "head": None,
                    "anchored": False, "error": self.error}
        return verify_chain(self.path)

    def __getattr__(self, name: str) -> Any:
        """Everything else (alerts, metrics, timeline, ...) hits the session."""
        return getattr(self.__dict__["session"], name)

    def close(self) -> None:
        if self._store is not None:
            self._store.close()
            self._store = None
