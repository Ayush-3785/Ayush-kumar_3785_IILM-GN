
"""
sla_throttler.py

SLA-aware Alert Throttling

Usage:
    - Create SLAConfig objects for each SLA tier.
    - Instantiate AlertThrottler with those configs.
    - For each alert, call throttler.should_send(alert) and then throttler.record_send(alert),
      or use throttler.process(alert, send_func) to automatically decide and call your send function.

This implementation is in-memory for simplicity. For production, replace the in-memory stores
with Redis or another distributed KV store so throttling is shared across instances.

Author: ChatGPT (GPT-5 Thinking mini)
"""

from dataclasses import dataclass, field
from collections import deque, defaultdict
from typing import Callable, Dict, Optional, Tuple
import time
import hashlib
import threading
import math
import random

# ----------------------------
# Data Structures / Types
# ----------------------------

@dataclass
class SLAConfig:
    name: str
    max_per_minute: int                    # sustained rate (alerts per minute)
    burst_capacity: int                    # how many alerts can burst at once
    dedupe_window_seconds: int             # window to suppress exact duplicate alerts
    backoff_base_seconds: int              # base for exponential backoff
    backoff_cap_seconds: int               # max backoff
    priority: int = 0                      # higher priority should be less throttled


@dataclass
class Alert:
    entity_id: str                         # e.g., service_name or host_id or customer_id
    severity: str                          # e.g., critical, warning, info
    message: str
    timestamp: float = field(default_factory=time.time)
    metadata: Dict = field(default_factory=dict)

    def fingerprint(self) -> str:
        """Create a deterministic fingerprint for dedupe based on entity, severity and message."""
        data = f"{self.entity_id}|{self.severity}|{self.message}"
        return hashlib.sha256(data.encode('utf-8')).hexdigest()


# ----------------------------
# Throttler Implementation
# ----------------------------

class AlertThrottler:
    """
    SLA-aware throttler that enforces:
      - per-SLA deterministic throughput limits (token bucket + sliding window)
      - per-entity isolation (separate counters)
      - deduplication window
      - exponential backoff per fingerprint
    
    For distributed deployment, replace `self.*` stores with Redis-backed equivalents.
    """

    def __init__(self, sla_configs: Dict[str, SLAConfig], default_sla: str = "bronze"):
        self.sla_configs = sla_configs
        self.default_sla = default_sla

        # In-memory state
        # token buckets: key = (entity_id, sla_name), value = (tokens, last_refill_ts)
        self._buckets: Dict[Tuple[str, str], Tuple[float, float]] = {}
        self._buckets_lock = threading.Lock()

        # sliding window counters for last 60 seconds: key -> deque[timestamp]
        self._recent: Dict[Tuple[str, str], deque] = defaultdict(deque)  # per (entity, sla)

        # dedupe table: fingerprint -> last_sent_ts
        self._dedupe_last_sent: Dict[str, float] = {}

        # backoff table: fingerprint -> (attempts, last_attempt_ts)
        self._backoff: Dict[str, Tuple[int, float]] = {}

    # ----------------------------
    # Token Bucket Helpers
    # ----------------------------
    def _refill_tokens(self, key: Tuple[str, str], sla: SLAConfig) -> None:
        """
        Refill tokens based on elapsed time. Token bucket rate is max_per_minute/60 tokens per second.
        Bucket capacity is 'burst_capacity'.
        """
        now = time.time()
        with self._buckets_lock:
            tokens, last_ts = self._buckets.get(key, (sla.burst_capacity, now))
            # rate per second
            rate_per_sec = sla.max_per_minute / 60.0
            elapsed = max(0.0, now - last_ts)
            new_tokens = min(sla.burst_capacity, tokens + elapsed * rate_per_sec)
            self._buckets[key] = (new_tokens, now)

    def _consume_token(self, key: Tuple[str, str], sla: SLAConfig, tokens_needed: float = 1.0) -> bool:
        """Try to consume tokens. Return True if allowed, False otherwise."""
        self._refill_tokens(key, sla)
        with self._buckets_lock:
            tokens, ts = self._buckets.get(key, (sla.burst_capacity, time.time()))
            if tokens >= tokens_needed:
                self._buckets[key] = (tokens - tokens_needed, ts)
                return True
            else:
                return False

    # ----------------------------
    # Sliding Window Helpers
    # ----------------------------
    def _prune_window(self, key: Tuple[str, str], window_seconds: int = 60) -> None:
        dq = self._recent[key]
        cutoff = time.time() - window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()

    def _count_in_window(self, key: Tuple[str, str], window_seconds: int = 60) -> int:
        self._prune_window(key, window_seconds)
        return len(self._recent[key])

    # ----------------------------
    # Backoff / Dedupe Helpers
    # ----------------------------
    def _is_in_dedupe(self, fingerprint: str, dedupe_window: int) -> bool:
        last = self._dedupe_last_sent.get(fingerprint)
        if last is None:
            return False
        return (time.time() - last) < dedupe_window

    def _get_backoff_delay(self, fingerprint: str, sla: SLAConfig) -> float:
        attempts, last_ts = self._backoff.get(fingerprint, (0, 0.0))
        if attempts == 0:
            return 0.0
        delay = sla.backoff_base_seconds * (2 ** (attempts - 1))
        return min(delay, sla.backoff_cap_seconds)

    def _backoff_allows(self, fingerprint: str, sla: SLAConfig) -> bool:
        attempts, last_ts = self._backoff.get(fingerprint, (0, 0.0))
        if attempts == 0:
            return True
        allowed_after = last_ts + self._get_backoff_delay(fingerprint, sla)
        return time.time() >= allowed_after

    # ----------------------------
    # Public Methods
    # ----------------------------
    def decide(self, alert: Alert, sla_name: Optional[str] = None) -> Tuple[bool, str]:
        """
        Decide whether to send the alert now.
        Returns (allowed: bool, reason: str)
        """
        sla_name = sla_name or self.default_sla
        sla = self.sla_configs.get(sla_name)
        if sla is None:
            return False, f"SLA '{sla_name}' not found"

        key = (alert.entity_id, sla.name)
        fp = alert.fingerprint()

        # 1) Dedupe: exact duplicate within dedupe window -> suppress
        if self._is_in_dedupe(fp, sla.dedupe_window_seconds):
            return False, "suppressed: dedupe window"

        # 2) Backoff: if repeated sends of same fingerprint => exponential backoff
        if not self._backoff_allows(fp, sla):
            return False, "suppressed: exponential backoff"

        # 3) Sliding window check: if we've exceeded sustained rate -> deny
        # Use window 60 seconds to compare with per-minute limit
        count_last_minute = self._count_in_window(key, window_seconds=60)
        if count_last_minute >= sla.max_per_minute:
            return False, "suppressed: sustained rate exceeded"

        # 4) Token bucket attempt to allow bursts
        if not self._consume_token(key, sla, tokens_needed=1.0):
            return False, "suppressed: burst capacity exhausted"

        # Allowed
        return True, "allowed"

    def record_send(self, alert: Alert, sla_name: Optional[str] = None, success: bool = True) -> None:
        """
        Record that an alert was sent (or attempted). This updates dedupe table, sliding window, and backoff counters.
        - If success=True -> mark dedupe last sent and increment sliding window.
        - If success=False -> increment backoff attempts (so repeated failure leads to backoff).
        """
        sla_name = sla_name or self.default_sla
        sla = self.sla_configs.get(sla_name)
        if sla is None:
            return

        key = (alert.entity_id, sla.name)
        fp = alert.fingerprint()
        now = time.time()

        if success:
            # mark dedupe
            self._dedupe_last_sent[fp] = now
            # push to sliding window
            dq = self._recent[key]
            dq.append(now)
            # reset backoff on success
            if fp in self._backoff:
                del self._backoff[fp]
        else:
            attempts, last_ts = self._backoff.get(fp, (0, 0.0))
            self._backoff[fp] = (attempts + 1, now)

    def process(self, alert: Alert, send_func: Callable[[Alert], bool], sla_name: Optional[str] = None) -> Dict:
        """
        Convenience: decide + optionally call sender, record result.
        send_func must be a callable that takes Alert and returns True on success, False on failure.
        Returns a dict with the outcome and reason.
        """
        allowed, reason = self.decide(alert, sla_name=sla_name)
        result = {"allowed": allowed, "reason": reason}
        if not allowed:
            # record that we suppressed (we treat suppressed as not sent; could track metrics)
            return result

        # attempt to send
        try:
            ok = send_func(alert)
        except Exception as e:
            ok = False
            result['send_exception'] = str(e)

        self.record_send(alert, sla_name=sla_name, success=bool(ok))
        result['sent'] = ok
        return result

    # ----------------------------
    # Utilities / administrative helpers
    # ----------------------------
    def get_state_snapshot(self) -> Dict:
        """Return a lightweight snapshot for metrics / debugging."""
        return {
            "buckets": {k: v for k, v in self._buckets.items()},
            "recent_counts": {k: len(v) for k, v in self._recent.items()},
            "dedupe_entries": len(self._dedupe_last_sent),
            "backoff_entries": dict(self._backoff),
        }


# ----------------------------
# Example / Simulation
# ----------------------------

if __name__ == "__main__":
    # Define SLA tiers
    sla_gold = SLAConfig(
        name="gold",
        max_per_minute=120,          # 2 alerts per second sustained
        burst_capacity=60,           # up to 60 alerts can burst
        dedupe_window_seconds=30,    # suppress identical alerts within 30s
        backoff_base_seconds=5,
        backoff_cap_seconds=300,
        priority=10
    )

    sla_silver = SLAConfig(
        name="silver",
        max_per_minute=30,
        burst_capacity=15,
        dedupe_window_seconds=60,
        backoff_base_seconds=10,
        backoff_cap_seconds=600,
        priority=5
    )

    sla_bronze = SLAConfig(
        name="bronze",
        max_per_minute=6,
        burst_capacity=6,
        dedupe_window_seconds=300,
        backoff_base_seconds=30,
        backoff_cap_seconds=3600,
        priority=1
    )

    configs = {"gold": sla_gold, "silver": sla_silver, "bronze": sla_bronze}
    throttler = AlertThrottler(configs, default_sla="silver")

    # A simple "send" function that simulates random failures
    def fake_send(alert: Alert) -> bool:
        # Simulate network failures 10% of the time
        if random.random() < 0.1:
            return False
        print(f"SENT [{alert.entity_id} {alert.severity}] {alert.message}")
        return True

    # Simulate a flood of alerts for entity "svc-A"
    entity = "svc-A"
    alert_msg = "DB connection failure on primary"
    prints = []
    for i in range(40):
        a = Alert(entity_id=entity, severity="critical", message=alert_msg)
        outcome = throttler.process(a, fake_send, sla_name="silver")
        # print a concise trace
        prints.append((i+1, outcome))
        time.sleep(0.05)  # small spacing to let token bucket refill slightly

    print("\n--- Results (first 20 shown) ---")
    for i, outcome in prints[:20]:
        print(f"{i:02d}: allowed={outcome.get('allowed')} reason={outcome.get('reason')} sent={outcome.get('sent', False)}")

    print("\nState snapshot:")
    import pprint
    pprint.pprint(throttler.get_state_snapshot())
