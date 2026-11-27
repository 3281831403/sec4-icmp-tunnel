"""Detection primitives for ICMP echo tunnels.

The module works on normalized echo packets and on policy dictionaries.  A
packet records the payload size, raw payload, round-trip time, target address
and capture timestamp.  Policies supply the window, thresholds and switches
used by the individual checks.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any


def _as_payload(value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError("payload must be bytes or text")


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _normalize_target(target: Any) -> str:
    return str(target).strip()


def parse_packet(packet: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize one echo packet into the internal representation."""

    if not isinstance(packet, Mapping):
        raise TypeError("packet must be a mapping")

    payload = _as_payload(packet.get("payload", b""))
    size = int(packet.get("size", len(payload)))
    return {
        "size": size,
        "payload": payload,
        "rtt": float(packet.get("rtt", 0.0)),
        "target": _normalize_target(packet.get("target", "")),
        "timestamp": float(packet.get("timestamp", 0.0)),
    }


def _parsed(window: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [parse_packet(item) for item in window]


def _window_span(
    packets: Sequence[dict[str, Any]], seconds: float
) -> list[dict[str, Any]]:
    if not packets:
        return []
    if seconds <= 0:
        return list(packets)
    latest = max(packet["timestamp"] for packet in packets)
    cutoff = latest - float(seconds)
    return [packet for packet in packets if packet["timestamp"] >= cutoff]


def _size_spread_anomalous(
    packets: Sequence[dict[str, Any]], policy: Mapping[str, Any]
) -> bool:
    if len(packets) < 2:
        return False
    sizes = [packet["size"] for packet in packets]
    tolerance = float(policy.get("size_tolerance", 0))
    return max(sizes) - min(sizes) > tolerance


def check_size_distribution(
    window: Sequence[Mapping[str, Any]], policy: Mapping[str, Any]
) -> bool:
    """Return True when the payload sizes in the window look anomalous."""

    packets = _window_span(_parsed(window), policy.get("window_seconds", 0))
    return _size_spread_anomalous(packets, policy)


def payload_entropy(payload: Any) -> float:
    """Return the Shannon entropy of the payload in bits per byte."""

    data = _as_payload(payload)
    if not data:
        return 0.0
    total = len(data)
    entropy = 0.0
    for count in Counter(data).values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return entropy


def check_rate(
    window: Sequence[Mapping[str, Any]],
    target: str,
    policy: Mapping[str, Any],
) -> bool:
    """Return True when the request frequency for the target is excessive."""

    wanted = _normalize_target(target)
    scoped = [
        packet for packet in _parsed(window) if packet["target"] == wanted
    ]
    scoped = _window_span(scoped, policy.get("window_seconds", 0))
    limit = int(policy.get("rate_limit", 1))
    return len(scoped) > limit


def _size_component(
    packets: Sequence[dict[str, Any]], policy: Mapping[str, Any]
) -> float:
    if len(packets) < 2:
        return 0.0
    sizes = [packet["size"] for packet in packets]
    tolerance = max(float(policy.get("size_tolerance", 1)), 1.0)
    return min(1.0, (max(sizes) - min(sizes)) / tolerance)


def _entropy_component(
    packets: Sequence[dict[str, Any]], policy: Mapping[str, Any]
) -> float:
    if not packets or not policy.get("payload_detection", True):
        return 0.0
    threshold = max(float(policy.get("entropy_threshold", 8.0)), 1e-9)
    average = sum(payload_entropy(packet["payload"]) for packet in packets) / len(
        packets
    )
    return min(1.0, average / threshold)


def _rate_component(
    packets: Sequence[dict[str, Any]], policy: Mapping[str, Any]
) -> float:
    limit = max(int(policy.get("rate_limit", 1)), 1)
    return min(1.0, len(packets) / (2.0 * limit))


def _rtt_component(
    packets: Sequence[dict[str, Any]], policy: Mapping[str, Any]
) -> float:
    if not packets:
        return 0.0
    ceiling = max(float(policy.get("rtt_max_ms", 1.0)), 1e-9)
    average = sum(float(packet["rtt"]) for packet in packets) / len(packets)
    return min(1.0, average / ceiling)


def _weighted_score(
    packets: Sequence[dict[str, Any]], policy: Mapping[str, Any]
) -> float:
    if not packets:
        return 0.0
    value = (
        0.25 * _size_component(packets, policy)
        + 0.25 * _entropy_component(packets, policy)
        + 0.25 * _rate_component(packets, policy)
        + 0.25 * _rtt_component(packets, policy)
    )
    return min(1.0, max(0.0, value))


def _score_window(
    packets: Sequence[dict[str, Any]],
    policy: Mapping[str, Any],
) -> float:
    value = _weighted_score(packets, policy)
    if _size_spread_anomalous(packets, policy):
        # An anomalous payload size distribution must trigger an alert, so
        # the score never lands below the policy alert threshold.
        value = max(value, float(policy.get("score_threshold", 0.5)))
    return round(min(1.0, max(0.0, value)), 6)


def _same_packet(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    return (
        left.get("size"),
        left.get("payload"),
        left.get("rtt"),
        left.get("target"),
        left.get("timestamp"),
    ) == (
        right.get("size"),
        right.get("payload"),
        right.get("rtt"),
        right.get("target"),
        right.get("timestamp"),
    )


def score(
    window: Sequence[Mapping[str, Any]],
    packet: Mapping[str, Any],
    policy: Mapping[str, Any],
) -> float:
    """Combine size, payload, rate and round-trip evidence into a score."""

    current = parse_packet(packet)
    packets = [
        item
        for item in _parsed(window)
        if item["target"] == current["target"]
    ]
    if not any(_same_packet(item, current) for item in packets):
        packets.append(current)
    packets = _window_span(packets, policy.get("window_seconds", 0))
    return _score_window(packets, policy)


def decide(score: float, policy: Mapping[str, Any]) -> str:
    """Turn a score into a stable decision label."""

    threshold = float(policy.get("score_threshold", 0.5))
    return "alert" if score >= threshold else "normal"


def validate_policy(policy: Mapping[str, Any]) -> list[str]:
    """Return policy problems that would make detection unreliable."""

    issues: list[str] = []

    window = policy.get("window_seconds")
    if not _is_number(window) or float(window) <= 0:
        issues.append("missing_window")

    score_threshold = policy.get("score_threshold")
    if not _is_number(score_threshold) or not 0 <= float(score_threshold) <= 1:
        issues.append("threshold_out_of_range:score_threshold")

    entropy_threshold = policy.get("entropy_threshold")
    if not _is_number(entropy_threshold) or not 0 <= float(entropy_threshold) <= 8:
        issues.append("threshold_out_of_range:entropy_threshold")

    size_tolerance = policy.get("size_tolerance")
    if not _is_number(size_tolerance) or float(size_tolerance) < 0:
        issues.append("threshold_out_of_range:size_tolerance")

    rate_limit = policy.get("rate_limit")
    if not _is_number(rate_limit) or float(rate_limit) < 1:
        issues.append("threshold_out_of_range:rate_limit")

    rtt_max = policy.get("rtt_max_ms")
    if not _is_number(rtt_max) or float(rtt_max) <= 0:
        issues.append("threshold_out_of_range:rtt_max_ms")

    return issues


def _reasons(
    packets: Sequence[dict[str, Any]], policy: Mapping[str, Any]
) -> list[str]:
    if not packets:
        return ["empty"]

    reasons: list[str] = []
    if _size_spread_anomalous(packets, policy):
        reasons.append("size_distribution")

    if policy.get("payload_detection", True):
        entropy_limit = float(policy.get("entropy_threshold", 8.0))
        entropy = sum(payload_entropy(packet["payload"]) for packet in packets) / len(
            packets
        )
        if entropy >= entropy_limit:
            reasons.append("payload_entropy")

    if len(packets) > int(policy.get("rate_limit", 1)):
        reasons.append("request_rate")

    rtt_limit = float(policy.get("rtt_max_ms", 1.0))
    average_rtt = sum(float(packet["rtt"]) for packet in packets) / len(packets)
    if average_rtt >= rtt_limit:
        reasons.append("round_trip_time")

    return reasons or ["within_policy"]


def detect_batch(
    targets: Mapping[str, Sequence[Mapping[str, Any]]],
    policy: Mapping[str, Any],
) -> dict[str, dict[str, Any]]:
    """Detect each supplied target and return an explained result per target."""

    results: dict[str, dict[str, Any]] = {}

    for target, packets in targets.items():
        parsed = _window_span(
            [parse_packet(packet) for packet in packets],
            policy.get("window_seconds", 0),
        )
        if not parsed:
            results[target] = {
                "score": 0.0,
                "decision": "normal",
                "reasons": ["empty"],
            }
            continue

        value = _score_window(parsed, policy)
        results[target] = {
            "score": value,
            "decision": decide(value, policy),
            "reasons": _reasons(parsed, policy),
        }

    return results
