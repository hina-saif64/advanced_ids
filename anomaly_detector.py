"""Hybrid statistical and behavioral network anomaly detection module."""

from collections import deque
from dataclasses import dataclass, field
import math
import time
from typing import Deque, Dict, List, Optional, Tuple, Union


@dataclass
class AnomalyResult:
    """Result returned by ``HybridAnomalyDetector.observe_packet``."""

    is_anomalous: bool
    anomaly_score: float
    packet_rate_pps: float = 0.0
    unique_ports: int = 0
    z_score: float = 0.0
    syn_ratio: float = 0.0
    reasons: List[str] = field(default_factory=list)


class WelfordTracker:
    """Online mean, variance, and Z-score tracker using Welford's algorithm."""

    def __init__(self, warmup_samples: int = 10, min_std: float = 1.0):
        self.warmup_samples = warmup_samples
        self.min_std = min_std
        self.count: int = 0
        self.mean: float = 0.0
        self.m2: float = 0.0

    def update(self, value: float) -> None:
        """Incorporate a new observation into the running baseline."""
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        delta2 = value - self.mean
        self.m2 += delta * delta2

    @property
    def variance(self) -> float:
        if self.count < 2:
            return 0.0
        return self.m2 / (self.count - 1)

    @property
    def std(self) -> float:
        return math.sqrt(self.variance)

    def z_score(self, value: float) -> float:
        """Compute the Z-score of ``value`` relative to the learned baseline."""
        if self.count < self.warmup_samples:
            return 0.0
        scale = max(self.std, self.min_std)
        return (value - self.mean) / scale


def _is_syn_only(tcp_flags: Union[str, int, object]) -> bool:
    """Return True if TCP flags represent a SYN packet without ACK."""
    if isinstance(tcp_flags, int):
        syn_flag = 0x02
        ack_flag = 0x10
        return bool(tcp_flags & syn_flag) and not bool(tcp_flags & ack_flag)
    flag_str = str(tcp_flags).upper()
    return "S" in flag_str and "A" not in flag_str


class HybridAnomalyDetector:
    """Sliding-window behavioral and Welford-baseline statistical anomaly detector."""

    def __init__(
        self,
        window_seconds: float = 10.0,
        rate_threshold: float = 15.0,
        port_threshold: int = 5,
        z_threshold: float = 3.0,
        ssh_threshold: int = 4,
        score_threshold: float = 0.6,
        warmup_samples: int = 10,
    ):
        self.window_seconds = window_seconds
        self.rate_threshold = rate_threshold
        self.port_threshold = port_threshold
        self.z_threshold = z_threshold
        self.ssh_threshold = ssh_threshold
        self.score_threshold = score_threshold

        self._windows: Dict[str, Deque[Tuple[float, int, int, bool]]] = {}
        self._rate_baseline = WelfordTracker(warmup_samples=warmup_samples, min_std=1.0)
        self._size_baseline = WelfordTracker(warmup_samples=warmup_samples, min_std=32.0)

    def reset(self) -> None:
        """Clear all per-IP windows and statistical baselines."""
        self._windows.clear()
        self._rate_baseline = WelfordTracker(
            warmup_samples=self._rate_baseline.warmup_samples,
            min_std=self._rate_baseline.min_std,
        )
        self._size_baseline = WelfordTracker(
            warmup_samples=self._size_baseline.warmup_samples,
            min_std=self._size_baseline.min_std,
        )

    def observe_packet(
        self,
        src_ip: str,
        dst_port: int,
        packet_size: int,
        tcp_flags: Union[str, int, object],
        timestamp: Optional[float] = None,
    ) -> AnomalyResult:
        """Evaluate a single packet and return an ``AnomalyResult``."""
        now = time.time() if timestamp is None else float(timestamp)
        is_syn = _is_syn_only(tcp_flags)

        window = self._windows.setdefault(src_ip, deque())
        window.append((now, int(dst_port), int(packet_size), is_syn))

        cutoff = now - self.window_seconds
        while window and window[0][0] < cutoff:
            window.popleft()

        packet_count = len(window)
        span = max(now - window[0][0], 1.0) if packet_count > 1 else 1.0
        packet_rate_pps = packet_count / span

        unique_ports = len({entry[1] for entry in window})
        syn_count = sum(1 for entry in window if entry[3])
        syn_ratio = syn_count / packet_count if packet_count else 0.0
        ssh_syn_count = sum(1 for entry in window if entry[1] == 22 and entry[3])

        rate_z = self._rate_baseline.z_score(packet_rate_pps)
        size_z = abs(self._size_baseline.z_score(float(packet_size)))
        z_score = max(rate_z, size_z * 0.5)

        rate_score = min(1.0, packet_rate_pps / max(self.rate_threshold, 1e-6))
        port_score = min(1.0, unique_ports / max(self.port_threshold, 1))
        z_norm = min(1.0, max(0.0, z_score) / max(self.z_threshold, 1e-6))
        syn_score = syn_ratio if packet_rate_pps >= self.rate_threshold * 0.5 else 0.0
        ssh_score = min(1.0, ssh_syn_count / max(self.ssh_threshold, 1))

        weighted = (
            0.30 * rate_score
            + 0.25 * port_score
            + 0.25 * z_norm
            + 0.20 * max(syn_score, ssh_score)
        )
        peak = max(rate_score, port_score, z_norm, syn_score, ssh_score)

        if peak >= 1.0:
            anomaly_score = min(1.0, max(weighted, 0.65 + 0.35 * weighted))
        else:
            anomaly_score = min(1.0, weighted)

        anomaly_score = max(0.0, min(1.0, round(anomaly_score, 4)))
        is_anomalous = anomaly_score >= self.score_threshold

        reasons: List[str] = []
        if unique_ports >= self.port_threshold:
            reasons.append("port_scan")
        if packet_rate_pps >= self.rate_threshold and syn_ratio >= 0.7:
            reasons.append("syn_flood")
        elif packet_rate_pps >= self.rate_threshold:
            reasons.append("high_packet_rate")
        if ssh_syn_count >= self.ssh_threshold:
            reasons.append("ssh_brute_force")
        if z_score >= self.z_threshold:
            reasons.append("statistical_z_score")

        # Update baselines only on non-anomalous traffic so attacks do not skew them.
        if not is_anomalous:
            self._rate_baseline.update(packet_rate_pps)
            self._size_baseline.update(float(packet_size))

        return AnomalyResult(
            is_anomalous=is_anomalous,
            anomaly_score=anomaly_score,
            packet_rate_pps=round(packet_rate_pps, 4),
            unique_ports=unique_ports,
            z_score=round(z_score, 4),
            syn_ratio=round(syn_ratio, 4),
            reasons=reasons,
        )
