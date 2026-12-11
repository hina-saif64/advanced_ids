#!/usr/bin/env python3
"""Benchmark evaluation for HybridAnomalyDetector across labeled traffic scenarios."""

from dataclasses import dataclass
import json
from pathlib import Path
import time
from typing import Dict, List, Optional

from anomaly_detector import HybridAnomalyDetector


@dataclass(frozen=True)
class SimulatedPacket:
    """Labeled synthetic packet used for benchmark evaluation."""

    scenario: str
    src_ip: str
    dst_port: int
    packet_size: int
    tcp_flags: str
    timestamp: float
    is_attack: bool


def generate_scenarios(base_time: float = 1_700_000_000.0) -> List[SimulatedPacket]:
    """Generate 4 labeled network scenarios: Benign, Port Scan, SYN Flood, SSH Brute Force."""
    packets: List[SimulatedPacket] = []
    t = base_time

    # 1. Benign Traffic: normal web clients on ports 80/443 with mixed TCP flags
    benign_ips = ["10.0.1.10", "10.0.1.11", "10.0.1.12"]
    benign_flags = ["S", "SA", "A", "PA", "FA"]
    for i in range(60):
        src_ip = benign_ips[i % len(benign_ips)]
        dst_port = 443 if i % 2 == 0 else 80
        packet_size = 256 + (i * 37) % 1024
        flags = benign_flags[i % len(benign_flags)]
        packets.append(
            SimulatedPacket(
                scenario="Benign Traffic",
                src_ip=src_ip,
                dst_port=dst_port,
                packet_size=packet_size,
                tcp_flags=flags,
                timestamp=t,
                is_attack=False,
            )
        )
        t += 0.5

    # 2. Port Scan: single host probing many unique destination ports
    t += 5.0
    scan_ports = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
        143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 5900,
        6379, 8080, 8443, 9000, 27017,
    ]
    for port in scan_ports:
        packets.append(
            SimulatedPacket(
                scenario="Port Scan",
                src_ip="198.51.100.20",
                dst_port=port,
                packet_size=64,
                tcp_flags="S",
                timestamp=t,
                is_attack=True,
            )
        )
        t += 0.2

    # 3. SYN Flood: high-rate SYN-only burst targeting port 80
    t += 5.0
    for _ in range(60):
        packets.append(
            SimulatedPacket(
                scenario="SYN Flood",
                src_ip="198.51.100.30",
                dst_port=80,
                packet_size=60,
                tcp_flags="S",
                timestamp=t,
                is_attack=True,
            )
        )
        t += 0.02

    # 4. SSH Brute Force: repeated SYN connection attempts to port 22
    t += 5.0
    for _ in range(25):
        packets.append(
            SimulatedPacket(
                scenario="SSH Brute Force",
                src_ip="198.51.100.40",
                dst_port=22,
                packet_size=74,
                tcp_flags="S",
                timestamp=t,
                is_attack=True,
            )
        )
        t += 0.2

    return packets


def evaluate_scenarios(
    detector: Optional[HybridAnomalyDetector] = None,
) -> Dict[str, object]:
    """Run all 4 scenarios through the detector and compute classification metrics."""
    engine = detector if detector is not None else HybridAnomalyDetector()
    packets = generate_scenarios()

    tp = fp = tn = fn = 0
    latencies_ms: List[float] = []
    scenario_stats: Dict[str, Dict[str, int]] = {}

    for pkt in packets:
        stats = scenario_stats.setdefault(
            pkt.scenario, {"total": 0, "flagged": 0, "expected_attack": int(pkt.is_attack)}
        )
        stats["total"] += 1

        start = time.perf_counter()
        result = engine.observe_packet(
            src_ip=pkt.src_ip,
            dst_port=pkt.dst_port,
            packet_size=pkt.packet_size,
            tcp_flags=pkt.tcp_flags,
            timestamp=pkt.timestamp,
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        latencies_ms.append(elapsed_ms)

        predicted = result.is_anomalous
        if predicted:
            stats["flagged"] += 1

        if pkt.is_attack and predicted:
            tp += 1
        elif not pkt.is_attack and predicted:
            fp += 1
        elif not pkt.is_attack and not predicted:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1_score = (
        2.0 * precision * recall / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )
    false_positive_rate = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    mean_latency_ms = sum(latencies_ms) / len(latencies_ms) if latencies_ms else 0.0

    scenarios_summary = {}
    for name, stats in scenario_stats.items():
        total = stats["total"]
        flagged = stats["flagged"]
        scenarios_summary[name] = {
            "total_packets": total,
            "flagged_packets": flagged,
            "flag_rate": round(flagged / total, 4) if total else 0.0,
            "is_attack": bool(stats["expected_attack"]),
        }

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1_score, 4),
        "false_positive_rate": round(false_positive_rate, 4),
        "mean_latency_ms": round(mean_latency_ms, 6),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "total_packets": len(packets),
        "scenarios": scenarios_summary,
    }


def run_benchmark(output_path: str = "benchmark_results.json") -> Dict[str, object]:
    """Execute the benchmark, print summary metrics, and save JSON results."""
    results = evaluate_scenarios()

    destination = Path(output_path)
    destination.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    print("=== Hybrid Anomaly Detector Benchmark Results ===")
    print(f"Precision:           {results['precision']:.4f}")
    print(f"Recall:              {results['recall']:.4f}")
    print(f"F1-Score:            {results['f1_score']:.4f}")
    print(f"False Positive Rate: {results['false_positive_rate']:.4f}")
    print(f"Mean Latency (ms):   {results['mean_latency_ms']:.6f}")
    print(f"Saved results to:    {destination}")

    return results


if __name__ == "__main__":
    run_benchmark()
