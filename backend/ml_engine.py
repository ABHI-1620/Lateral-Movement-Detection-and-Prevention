"""
ML Anomaly Detection Engine — Isolation Forest
Phase 10: Replaces the fixed-threshold UEBA heuristic with a proper
unsupervised machine-learning model that adapts to each environment's baseline.
"""
import os
import logging
import json
from datetime import datetime, timedelta
from collections import defaultdict
from pathlib import Path

# numpy and sklearn are imported lazily inside functions/methods so they
# never block uvicorn startup (sklearn alone takes 6+ seconds on cold import)
np = None  # assigned on first use via _ensure_numpy()

def _ensure_numpy():
    global np
    if np is None:
        import numpy as _np
        np = _np
    return np

logger = logging.getLogger("MLEngine")

# ── Model persistence path ─────────────────────────────────────────────────
MODEL_DIR = Path(__file__).parent / "ml_models"
MODEL_PATH = MODEL_DIR / "anomaly_model.pkl"

# ── Isolation Forest hyper-parameters ─────────────────────────────────────
CONTAMINATION = 0.05   # Expected fraction of anomalies in the training data
N_ESTIMATORS  = 100    # Number of trees
RANDOM_STATE  = 42

# ── Scoring thresholds (IsolationForest returns negative = more anomalous) ─
ANOMALY_THRESHOLD = -0.10  # score < this → flagged as anomaly


def _safe_import_sklearn():
    """Gracefully import scikit-learn — returns None if not installed."""
    try:
        from sklearn.ensemble import IsolationForest
        import joblib
        return IsolationForest, joblib
    except ImportError:
        logger.warning(
            "[MLEngine] scikit-learn/joblib not installed. "
            "Run: pip install scikit-learn joblib numpy  "
            "Falling back to heuristic mode."
        )
        return None, None


# ── Feature extraction ─────────────────────────────────────────────────────

def _extract_features(events: list):
    """
    Given a list of auth event dicts (from _get_recent_auth_events),
    compute a feature vector describing the *pattern* of authentication
    behaviour in this window.

    Features (per window):
      0  interval_mean   – mean seconds between successive logins
      1  interval_std    – std-dev of intervals (low → scripted cadence)
      2  burst_count     – events in the last 60 s
      3  hour_of_day     – latest event's hour (0-23)
      4  unique_targets  – number of distinct target_machine values
      5  unique_users    – number of distinct target_user_name values
      6  ntlm_ratio      – fraction of events using NTLM auth package
      7  logon3_ratio    – fraction with logon_type == 3 (network)
    """
    np = _ensure_numpy()
    if not events:
        return np.zeros((1, 8))

    # Sort by timestamp
    def _ts(e):
        ts = e.get("_ts")
        if isinstance(ts, datetime):
            return ts.timestamp()
        if isinstance(ts, (int, float)):
            return float(ts)
        try:
            return datetime.fromisoformat(str(ts)).timestamp()
        except Exception:
            return 0.0

    events_sorted = sorted(events, key=_ts)
    timestamps = [_ts(e) for e in events_sorted]

    # Intervals
    if len(timestamps) >= 2:
        intervals = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]
        interval_mean = float(np.mean(intervals))
        interval_std  = float(np.std(intervals)) if len(intervals) > 1 else 0.0
    else:
        interval_mean = 0.0
        interval_std  = 0.0

    # Burst count (last 60 s)
    latest_ts = timestamps[-1] if timestamps else 0.0
    burst_count = sum(1 for t in timestamps if latest_ts - t <= 60)

    # Hour of day (IST)
    try:
        from datetime import timedelta
        ist_time = datetime.fromtimestamp(latest_ts) + timedelta(hours=5, minutes=30)
        hour_of_day = ist_time.hour if latest_ts else 0
    except Exception:
        hour_of_day = 0

    # Diversity
    unique_targets = len(set(e.get("target_machine", "") or "" for e in events))
    unique_users   = len(set(e.get("target_user_name", "") or "" for e in events))

    # Auth-package ratios
    n = len(events)
    ntlm_count = sum(1 for e in events if "NTLM" in str(e.get("authentication_package", "")).upper())
    logon3_count = sum(1 for e in events if e.get("logon_type") == 3)
    ntlm_ratio   = ntlm_count  / n if n else 0.0
    logon3_ratio = logon3_count / n if n else 0.0

    return np.array([[
        interval_mean, interval_std, float(burst_count),
        float(hour_of_day), float(unique_targets), float(unique_users),
        ntlm_ratio, logon3_ratio
    ]])


# ── Feature names (for explanation) ───────────────────────────────────────
FEATURE_NAMES = [
    "Login interval mean (s)",
    "Login interval std-dev (s)",
    "Burst count (last 60 s)",
    "Hour of day",
    "Unique target hosts",
    "Unique users",
    "NTLM ratio",
    "Logon-type-3 ratio",
]

FEATURE_CONCERNS = [
    ("interval_mean",  0, "sub-second login cadence (machine-like)"),
    ("interval_std",   1, "zero-variance login timing (automated script)"),
    ("burst_count",    2, "login burst in last 60 s"),
    ("hour_of_day",    3, "off-hours activity"),
    ("unique_targets", 4, "accessing {v:.0f} unique hosts"),
    ("unique_users",   5, "using {v:.0f} distinct accounts"),
    ("ntlm_ratio",     6, "{v:.0%} NTLM authentication (hash-relay risk)"),
    ("logon3_ratio",   7, "{v:.0%} network logon type (lateral movement)"),
]

LOW_GOOD = {0, 1, 2}   # lower value = more anomalous for these features


def _explain(features, score: float, training_mean=None) -> str:
    """
    Produce a human-readable explanation of why this window was flagged.
    Identifies the top-2 most-deviant features.
    """
    np = _ensure_numpy()
    vec = features[0]
    reasons = []

    if training_mean is not None:
        deviations = np.abs(vec - training_mean)
    else:
        # Fallback: use raw magnitudes / known thresholds
        deviations = np.array([
            max(0, 2.0  - vec[0]),   # interval_mean: low is bad
            max(0, 0.5  - vec[1]),   # interval_std : low is bad
            max(0, vec[2] - 5),      # burst: high is bad
            max(0, abs(vec[3] - 12)),# off-hours
            max(0, vec[4] - 2),      # unique targets
            max(0, vec[5] - 2),      # unique users
            vec[6],                  # ntlm ratio
            vec[7],                  # logon3 ratio
        ])

    top_idx = np.argsort(deviations)[::-1][:2]
    for idx in top_idx:
        v = float(vec[idx])
        _, _, tmpl = FEATURE_CONCERNS[idx]
        try:
            reasons.append(tmpl.format(v=v))
        except Exception:
            reasons.append(f"{FEATURE_NAMES[idx]}={v:.2f}")

    reason_str = "; ".join(reasons) if reasons else "statistical outlier"
    return (
        f"ML-UEBA [score={score:.3f}]: Anomalous authentication pattern — "
        f"{reason_str}. Isolation Forest detected behaviour outside the "
        f"established baseline (contamination={CONTAMINATION})."
    )


# ── Main class ─────────────────────────────────────────────────────────────

class AnomalyDetector:
    """
    Isolation Forest-based anomaly detector for authentication event windows.

    Usage:
        detector = AnomalyDetector()
        detector.train(historical_events)   # call once at startup / daily
        result = detector.score(recent_events)
        # → {"score": -0.72, "is_anomaly": True, "reason": "..."}
    """

    def __init__(self):
        self._model             = None
        self._training_mean     = None
        self._trained_at: datetime | None = None
        self._training_samples: int = 0
        self._sklearn_available = False
        self._IsolationForest   = None
        self._joblib            = None
        # sklearn is NOT imported here — call _ensure_sklearn() before first use
        MODEL_DIR.mkdir(parents=True, exist_ok=True)
        self._try_load_model()

    def _ensure_sklearn(self):
        """Lazy-import sklearn the first time it is actually needed."""
        if self._IsolationForest is None:
            self._IsolationForest, self._joblib = _safe_import_sklearn()
            self._sklearn_available = self._IsolationForest is not None

    # ── Model persistence ──────────────────────────────────────────────────

    def _try_load_model(self):
        self._ensure_sklearn()
        if not self._sklearn_available:
            return
        if MODEL_PATH.exists():
            try:
                bundle = self._joblib.load(MODEL_PATH)
                self._model           = bundle.get("model")
                self._training_mean   = bundle.get("training_mean")
                self._trained_at      = bundle.get("trained_at")
                self._training_samples = bundle.get("training_samples", 0)
                logger.info(
                    f"[MLEngine] Loaded persisted model trained at "
                    f"{self._trained_at} ({self._training_samples} samples)"
                )
            except Exception as e:
                logger.warning(f"[MLEngine] Could not load model: {e}")

    def _save_model(self):
        if not self._sklearn_available or self._model is None:
            return
        bundle = {
            "model":            self._model,
            "training_mean":    self._training_mean,
            "trained_at":       self._trained_at,
            "training_samples": self._training_samples,
        }
        self._joblib.dump(bundle, MODEL_PATH)
        logger.info(f"[MLEngine] Model saved → {MODEL_PATH}")

    # ── Training ───────────────────────────────────────────────────────────

    def train(self, all_events: list):
        """
        Train (or retrain) the Isolation Forest on all historical auth events.
        Each sliding 5-minute window of events becomes one training sample.
        """
        self._ensure_sklearn()
        if not self._sklearn_available:
            return

        if not all_events:
            logger.warning("[MLEngine] No events available for training.")
            return

        # Build training matrix from 5-min windows (step 1 min)
        def _ts(e):
            ts = e.get("_ts")
            if isinstance(ts, datetime):
                return ts.timestamp()
            try:
                return float(ts)
            except Exception:
                return 0.0

        events_sorted = sorted(all_events, key=_ts)
        if not events_sorted:
            return

        start_ts  = _ts(events_sorted[0])
        end_ts    = _ts(events_sorted[-1])
        WINDOW_S  = 5 * 60   # 5-minute window
        STEP_S    = 60        # 1-minute step

        feature_rows = []
        t = start_ts
        while t <= end_ts:
            window = [e for e in events_sorted if t - WINDOW_S <= _ts(e) <= t]
            if window:
                feature_rows.append(_extract_features(window)[0])
            t += STEP_S

        if len(feature_rows) < 10:
            logger.warning(
                f"[MLEngine] Only {len(feature_rows)} windows for training — "
                "need ≥10 for reliable model. Skipping."
            )
            return

        X = np.array(feature_rows)
        self._training_mean = X.mean(axis=0)

        model = self._IsolationForest(
            n_estimators=N_ESTIMATORS,
            contamination=CONTAMINATION,
            random_state=RANDOM_STATE,
        )
        model.fit(X)

        self._model            = model
        self._trained_at       = datetime.utcnow()
        self._training_samples = len(feature_rows)
        self._save_model()
        logger.info(
            f"[MLEngine] Trained Isolation Forest on {self._training_samples} "
            f"windows from {len(all_events)} events."
        )

    # ── Scoring ────────────────────────────────────────────────────────────

    def score(self, recent_events: list) -> dict:
        """
        Score a window of recent auth events.

        Returns:
            {
                "score":       float (0 = most normal, negative = anomalous),
                "is_anomaly":  bool,
                "reason":      str,
                "features":    dict (feature_name → value),
            }
        """
        self._ensure_sklearn()
        features = _extract_features(recent_events)
        feature_dict = {name: float(features[0][i]) for i, name in enumerate(FEATURE_NAMES)}

        if self._sklearn_available and self._model is not None:
            raw_score = float(self._model.score_samples(features)[0])
            is_anomaly = raw_score < ANOMALY_THRESHOLD
        else:
            # Heuristic fallback when scikit-learn is unavailable
            interval_mean = features[0][0]
            interval_std  = features[0][1]
            is_anomaly = bool(interval_mean < 2.0 and interval_std < 0.5)
            raw_score = -0.5 if is_anomaly else 0.1

        reason = _explain(features, raw_score, self._training_mean)

        return {
            "score":      raw_score,
            "is_anomaly": is_anomaly,
            "reason":     reason,
            "features":   feature_dict,
        }

    # ── Status ─────────────────────────────────────────────────────────────

    def status(self) -> dict:
        """Return metadata about this detector instance."""
        return {
            "sklearn_available":  self._sklearn_available,
            "model_trained":      self._model is not None,
            "trained_at":         self._trained_at.isoformat() + 'Z' if self._trained_at else None,
            "training_samples":   self._training_samples,
            "anomaly_threshold":  ANOMALY_THRESHOLD,
            "contamination":      CONTAMINATION,
            "n_estimators":       N_ESTIMATORS,
            "feature_names":      FEATURE_NAMES,
        }

    def reset(self) -> dict:
        """Wipe the trained model from memory and disk, returning to an untrained state."""
        self._model = None
        self._training_mean = None
        self._trained_at = None
        self._training_samples = 0
        # Delete persisted model file from disk
        if MODEL_PATH.exists():
            MODEL_PATH.unlink()
            logger.info("[MLEngine] Model file deleted — reset to untrained state.")
        else:
            logger.info("[MLEngine] No model file to delete — already untrained.")
        return {"status": "reset", "model_trained": False}


# Module-level singleton used by detection_rules.py
_detector: AnomalyDetector | None = None


def get_detector() -> AnomalyDetector:
    """Return the module-level AnomalyDetector singleton (lazy init)."""
    global _detector
    if _detector is None:
        _detector = AnomalyDetector()
    return _detector
