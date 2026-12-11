"""Unit tests for HybridAnomalyDetector and benchmark_eval."""

import json
from pathlib import Path
import tempfile
import unittest

from anomaly_detector import AnomalyResult, HybridAnomalyDetector
import benchmark_eval


class HybridAnomalyDetectorTests(unittest.TestCase):
    """Verify sliding-window behavioral and statistical anomaly detection."""

    def test_benign_traffic_is_not_flagged(self):
        detector = HybridAnomalyDetector()
        base_time = 1_700_000_000.0
        flags_cycle = ["S", "SA", "A", "PA", "FA"]

        results = []
        for i in range(25):
            result = detector.observe_packet(
                src_ip="10.0.0.15",
                dst_port=443 if i % 2 == 0 else 80,
                packet_size=512 + (i % 5) * 64,
                tcp_flags=flags_cycle[i % len(flags_cycle)],
                timestamp=base_time + i * 0.5,
            )
            results.append(result)

        self.assertTrue(all(isinstance(r, AnomalyResult) for r in results))
        self.assertTrue(all(0.0 <= r.anomaly_score <= 1.0 for r in results))
        self.assertFalse(any(r.is_anomalous for r in results))

    def test_port_scan_is_detected(self):
        detector = HybridAnomalyDetector(port_threshold=5, window_seconds=10.0)
        base_time = 1_700_000_100.0
        ports = [21, 22, 23, 80, 443, 3389, 8080]

        last_result = None
        for idx, port in enumerate(ports):
            last_result = detector.observe_packet(
                src_ip="198.51.100.77",
                dst_port=port,
                packet_size=64,
                tcp_flags="S",
                timestamp=base_time + idx * 0.2,
            )

        self.assertIsNotNone(last_result)
        self.assertTrue(last_result.is_anomalous)
        self.assertGreaterEqual(last_result.anomaly_score, 0.6)
        self.assertGreaterEqual(last_result.unique_ports, 5)
        self.assertIn("port_scan", last_result.reasons)

    def test_sliding_window_expires_old_entries(self):
        detector = HybridAnomalyDetector(port_threshold=5, window_seconds=5.0)
        base_time = 1_700_000_200.0

        for idx, port in enumerate([21, 22, 23, 80]):
            detector.observe_packet(
                src_ip="198.51.100.88",
                dst_port=port,
                packet_size=64,
                tcp_flags="S",
                timestamp=base_time + idx * 0.2,
            )

        # Advance past the 5-second window; only 1 port should remain active.
        result = detector.observe_packet(
            src_ip="198.51.100.88",
            dst_port=443,
            packet_size=512,
            tcp_flags="PA",
            timestamp=base_time + 10.0,
        )
        self.assertEqual(result.unique_ports, 1)
        self.assertFalse(result.is_anomalous)


class BenchmarkRunnerTests(unittest.TestCase):
    """Verify benchmark_eval simulates all 4 scenarios and writes JSON output."""

    def test_benchmark_runner_produces_expected_metrics_and_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_file = Path(temp_dir) / "benchmark_results.json"
            results = benchmark_eval.run_benchmark(output_path=str(output_file))

            self.assertTrue(output_file.exists())
            saved = json.loads(output_file.read_text(encoding="utf-8"))

        for key in (
            "precision",
            "recall",
            "f1_score",
            "false_positive_rate",
            "mean_latency_ms",
            "scenarios",
        ):
            self.assertIn(key, saved)
            self.assertEqual(saved[key], results[key])

        self.assertEqual(
            set(saved["scenarios"].keys()),
            {"Benign Traffic", "Port Scan", "SYN Flood", "SSH Brute Force"},
        )
        self.assertGreaterEqual(saved["precision"], 0.9)
        self.assertGreater(saved["recall"], 0.5)
        self.assertLessEqual(saved["false_positive_rate"], 0.05)


if __name__ == "__main__":
    unittest.main()
