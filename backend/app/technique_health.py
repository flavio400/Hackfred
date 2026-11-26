from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Optional

from .models import Technique, TechniqueStats, TechniqueStatus

if TYPE_CHECKING:
    from .store import Store


#      un bug.


@dataclass
class TechniqueHealthConfig:
    auto_quarantine_enabled: bool = True
    auto_quarantine_curated: bool = False
    auto_quarantine_min_attempts: int = 8
    auto_quarantine_success_rate: float = 0.10
    auto_quarantine_max_consecutive_failures: int = 12

    historical_prior_strength: float = 10.0
    historical_neutral_rate: float = 0.5

    untested_health: float = 0.75
    quarantine_health: float = 0.20
    deprecated_health: float = 0.0
    tested_health_floor: float = 0.50
    tested_health_ceiling: float = 1.00

    @classmethod
    def from_settings(cls) -> "TechniqueHealthConfig":
        try:
            from .config import settings
        except Exception:
            return cls()
        g = lambda name, default: getattr(settings, name, default)  # noqa: E731
        return cls(
            auto_quarantine_enabled=bool(
                g("technique_auto_quarantine_enabled", cls.auto_quarantine_enabled)
            ),
            auto_quarantine_curated=bool(
                g("technique_auto_quarantine_curated", cls.auto_quarantine_curated)
            ),
            auto_quarantine_min_attempts=int(
                g(
                    "technique_auto_quarantine_min_attempts",
                    cls.auto_quarantine_min_attempts,
                )
            ),
            auto_quarantine_success_rate=float(
                g(
                    "technique_auto_quarantine_success_rate",
                    cls.auto_quarantine_success_rate,
                )
            ),
            auto_quarantine_max_consecutive_failures=int(
                g(
                    "technique_auto_quarantine_max_consecutive_failures",
                    cls.auto_quarantine_max_consecutive_failures,
                )
            ),
            historical_prior_strength=float(
                g("technique_health_prior_strength", cls.historical_prior_strength)
            ),
            historical_neutral_rate=float(
                g("technique_health_neutral_rate", cls.historical_neutral_rate)
            ),
            untested_health=float(g("technique_health_untested", cls.untested_health)),
            quarantine_health=float(
                g("technique_health_quarantine", cls.quarantine_health)
            ),
            deprecated_health=float(
                g("technique_health_deprecated", cls.deprecated_health)
            ),
            tested_health_floor=float(
                g("technique_health_tested_floor", cls.tested_health_floor)
            ),
            tested_health_ceiling=float(
                g("technique_health_tested_ceiling", cls.tested_health_ceiling)
            ),
        )


@dataclass(frozen=True)
class TechniqueHealth:
    technique_id: str
    configured_status: str = TechniqueStatus.ACTIVE.value
    effective_status: str = TechniqueStatus.ACTIVE.value
    source: str = "curated"
    attempts: int = 0
    successes: int = 0
    failures: int = 0
    success_rate: Optional[float] = None
    last_success_at: Optional[float] = None
    last_failure_at: Optional[float] = None
    consecutive_failures: int = 0
    quarantine_reason: str = ""
    health_component: float = 0.75

    @property
    def is_active(self) -> bool:
        return self.effective_status == TechniqueStatus.ACTIVE.value

    @property
    def is_quarantined(self) -> bool:
        return self.effective_status == TechniqueStatus.QUARANTINE.value

    @property
    def age_since_last_attempt(self) -> Optional[float]:
        stamps = [s for s in (self.last_success_at, self.last_failure_at) if s]
        if not stamps:
            return None
        return max(0.0, time.time() - max(stamps))

    def to_dict(self) -> dict:
        return {
            "technique_id": self.technique_id,
            "configured_status": self.configured_status,
            "effective_status": self.effective_status,
            "source": self.source,
            "attempts": self.attempts,
            "successes": self.successes,
            "failures": self.failures,
            "success_rate": self.success_rate,
            "last_success_at": self.last_success_at,
            "last_failure_at": self.last_failure_at,
            "consecutive_failures": self.consecutive_failures,
            "quarantine_reason": self.quarantine_reason,
            "health_component": round(self.health_component, 4),
        }


def _shrunk_rate(
    successes: int, failures: int, cfg: TechniqueHealthConfig
) -> float:
    total = successes + failures
    k = max(0.0, cfg.historical_prior_strength)
    p = min(1.0, max(0.0, cfg.historical_neutral_rate))
    return (successes + k * p) / (total + k)


def compute_health(
    technique: Technique,
    stats: Optional[TechniqueStats] = None,
    attempt_summary: Optional[dict] = None,
    cfg: Optional[TechniqueHealthConfig] = None,
) -> TechniqueHealth:

    cfg = cfg or TechniqueHealthConfig.from_settings()

    attempts = successes = failures = 0
    last_success_at = last_failure_at = None
    consecutive = 0
    if attempt_summary:
        attempts = int(attempt_summary.get("attempts", 0) or 0)
        successes = int(attempt_summary.get("successes", 0) or 0)
        failures = int(attempt_summary.get("failures", 0) or 0)
        last_success_at = attempt_summary.get("last_success_at")
        last_failure_at = attempt_summary.get("last_failure_at")
        consecutive = int(attempt_summary.get("consecutive_failures", 0) or 0)
    elif stats is not None:
        successes = int(stats.successes)
        failures = int(stats.failures)
        attempts = successes + failures

    total = successes + failures
    success_rate = (successes / total) if total else None

    configured = technique.status
    effective = configured.value
    reason = ""

    if configured == TechniqueStatus.DEPRECATED:
        effective = TechniqueStatus.DEPRECATED.value
    elif configured == TechniqueStatus.QUARANTINE:
        effective = TechniqueStatus.QUARANTINE.value
        reason = "configured"
    elif cfg.auto_quarantine_enabled and (
        technique.source != "curated" or cfg.auto_quarantine_curated
    ):
        if (
            attempts >= max(1, cfg.auto_quarantine_min_attempts)
            and success_rate is not None
            and success_rate < cfg.auto_quarantine_success_rate
        ):
            effective = TechniqueStatus.QUARANTINE.value
            reason = "low_success_rate"
        elif (
            cfg.auto_quarantine_max_consecutive_failures > 0
            and consecutive >= cfg.auto_quarantine_max_consecutive_failures
        ):
            effective = TechniqueStatus.QUARANTINE.value
            reason = "consecutive_failures"

    if effective == TechniqueStatus.DEPRECATED.value:
        health = cfg.deprecated_health
    elif effective == TechniqueStatus.QUARANTINE.value:
        health = cfg.quarantine_health
    elif attempts == 0:
        health = cfg.untested_health
    else:
        shrunk = _shrunk_rate(successes, failures, cfg)
        span = max(0.0, cfg.tested_health_ceiling - cfg.tested_health_floor)
        health = cfg.tested_health_floor + span * shrunk

    return TechniqueHealth(
        technique_id=technique.id,
        configured_status=configured.value,
        effective_status=effective,
        source=technique.source,
        attempts=attempts,
        successes=successes,
        failures=failures,
        success_rate=success_rate,
        last_success_at=last_success_at,
        last_failure_at=last_failure_at,
        consecutive_failures=consecutive,
        quarantine_reason=reason,
        health_component=max(0.0, min(1.0, health)),
    )


def build_health_map(
    techniques: Optional[list[Technique]] = None,
    store: Optional["Store"] = None,
    cfg: Optional[TechniqueHealthConfig] = None,
) -> dict[str, TechniqueHealth]:

    if techniques is None:
        from .technique_library import list_techniques

        techniques = list_techniques(include_inactive=True)

    stats_map: dict[str, TechniqueStats] = {}
    attempts_map: dict[str, dict] = {}
    if store is None:
        try:
            from .store import store as _default_store

            store = _default_store
        except Exception:
            store = None
    if store is not None:
        try:
            stats_map = store.technique_stats_map()
        except Exception:  # noqa: BLE001
            stats_map = {}
        try:
            attempts_map = store.technique_attempt_summary()
        except Exception:  # noqa: BLE001
            attempts_map = {}

    return {
        t.id: compute_health(
            t,
            stats=stats_map.get(t.id),
            attempt_summary=attempts_map.get(t.id),
            cfg=cfg,
        )
        for t in techniques
    }


def health_report(
    techniques: Optional[list[Technique]] = None,
    store: Optional["Store"] = None,
    cfg: Optional[TechniqueHealthConfig] = None,
    *,
    top_n: int = 10,
) -> dict:

    from .technique_library import last_load_report, list_techniques

    if techniques is None:
        techniques = list_techniques(include_inactive=True)
    health = build_health_map(techniques=techniques, store=store, cfg=cfg)

    by_status: dict[str, int] = {}
    by_source: dict[str, int] = {}
    quarantined: list[dict] = []
    tested: list[TechniqueHealth] = []
    for h in health.values():
        by_status[h.effective_status] = by_status.get(h.effective_status, 0) + 1
        by_source[h.source] = by_source.get(h.source, 0) + 1
        if h.is_quarantined:
            quarantined.append(h.to_dict())
        if h.attempts > 0:
            tested.append(h)

    tested.sort(key=lambda h: (h.success_rate or 0.0, -h.attempts))
    top_failures = [h.to_dict() for h in tested[: max(1, top_n)]]
    top_successes = [
        h.to_dict() for h in sorted(tested, key=lambda h: (-(h.success_rate or 0.0), -h.attempts))[: max(1, top_n)]
    ]

    return {
        "library": last_load_report().to_dict(),
        "summary": {
            "total": len(health),
            "untested": sum(1 for h in health.values() if h.attempts == 0),
            "tested": len(tested),
            "quarantined": len(quarantined),
            "by_effective_status": dict(sorted(by_status.items())),
            "by_source": dict(sorted(by_source.items())),
        },
        "quarantined": sorted(quarantined, key=lambda h: h["technique_id"]),
        "top_failures": top_failures,
        "top_successes": top_successes,
    }
