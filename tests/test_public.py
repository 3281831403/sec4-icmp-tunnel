"""Public tests for the ICMP echo tunnel detection module."""

from __future__ import annotations

from typing import Any

from icmpt import (
    check_size_distribution,
    detect_batch,
    parse_packet,
    payload_entropy,
    score,
)


def _policy(**overrides: Any) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "window_seconds": 10.0,
        "size_tolerance": 8,
        "entropy_threshold": 6.5,
        "rate_limit": 4,
        "rtt_max_ms": 200.0,
        "score_threshold": 0.55,
        "payload_detection": True,
    }
    policy.update(overrides)
    return policy


def _packet(
    size: int,
    payload: bytes,
    rtt: float,
    target: str,
    timestamp: float,
) -> dict[str, Any]:
    return {
        "size": size,
        "payload": payload,
        "rtt": rtt,
        "target": target,
        "timestamp": timestamp,
    }


def test_parse_packet_normalizes_echo_fields() -> None:
    raw = {
        "size": 16,
        "payload": b"probe-payload-01",
        "rtt": 12.5,
        "target": "192.0.2.10",
        "timestamp": 100.25,
    }

    packet = parse_packet(raw)

    assert packet["size"] == 16
    assert packet["payload"] == b"probe-payload-01"
    assert packet["rtt"] == 12.5
    assert packet["target"] == "192.0.2.10"
    assert packet["timestamp"] == 100.25


def test_size_distribution_accepts_tight_cluster_and_flags_spread() -> None:
    policy = _policy()
    target = "192.0.2.10"
    cluster = [
        _packet(100, b"a" * 100, 20.0, target, 0.0),
        _packet(101, b"b" * 101, 20.0, target, 1.0),
        _packet(99, b"c" * 99, 20.0, target, 2.0),
    ]
    spread = [
        _packet(100, b"a" * 100, 20.0, target, 0.0),
        _packet(100, b"b" * 100, 20.0, target, 1.0),
        _packet(900, b"c" * 900, 20.0, target, 2.0),
    ]

    assert check_size_distribution(cluster, policy) is False
    assert check_size_distribution(spread, policy) is True


def test_payload_entropy_distinguishes_random_and_repeated_bytes() -> None:
    repeated = b"A" * 256
    varied = bytes(range(256))

    assert payload_entropy(repeated) < 0.01
    assert payload_entropy(varied) > 7.5


def test_score_combines_payload_entropy_rate_and_rtt() -> None:
    policy = _policy()
    target = "192.0.2.10"
    window = [
        _packet(256, bytes(range(256)), 500.0, target, float(index))
        for index in range(6)
    ]

    value = score(window, window[-1], policy)

    assert value >= policy["score_threshold"]


def test_batch_keeps_each_target_window_independent() -> None:
    policy = _policy()
    noisy_target = "192.0.2.10"
    quiet_target = "198.51.100.20"
    noisy = [
        _packet(256, bytes(range(256)), 500.0, noisy_target, float(index))
        for index in range(6)
    ]
    quiet = [_packet(256, b"A" * 256, 10.0, quiet_target, 6.0)]

    results = detect_batch({noisy_target: noisy, quiet_target: quiet}, policy)

    assert results[noisy_target]["decision"] == "alert"
    assert results[quiet_target]["decision"] == "normal"
    assert results[quiet_target]["score"] < policy["score_threshold"]