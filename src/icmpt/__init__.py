"""Public interface for ICMP echo tunnel detection."""

from .detect import (
    check_rate,
    check_size_distribution,
    decide,
    detect_batch,
    parse_packet,
    payload_entropy,
    score,
    validate_policy,
)

__all__ = [
    "parse_packet",
    "check_size_distribution",
    "payload_entropy",
    "check_rate",
    "score",
    "decide",
    "validate_policy",
    "detect_batch",
]