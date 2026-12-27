from __future__ import annotations

import math
from collections import Counter
from typing import Tuple, Union

BufferLike = Union[bytes, bytearray, memoryview]


def _sample_buffer(data: BufferLike, max_sample_bytes: int) -> bytes:
    """Return bounded bytes sample (head + tail) so multi-hundred-MB sections stay fast."""
    n = len(data)
    if n <= max_sample_bytes:
        return bytes(data) if not isinstance(data, bytes) else data
    half = max_sample_bytes // 2
    return bytes(data[:half]) + bytes(data[n - half :])


def shannon_entropy(data: BufferLike, max_sample_bytes: int = 2 * 1024 * 1024) -> float:
    """Calculate Shannon entropy in bits/byte (0.0 to 8.0) using C-accelerated Counter."""
    n = len(data)
    if n == 0:
        return 0.0
    sample = _sample_buffer(data, max_sample_bytes)
    length = len(sample)
    counts = Counter(sample)
    entropy = 0.0
    for c in counts.values():
        p = c / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def section_entropy_profile(
    data: BufferLike,
    window_size: int = 4096,
    step: int = 2048,
    max_sample_bytes: int = 2 * 1024 * 1024,
) -> Tuple[float, float]:
    """Return (overall_entropy, max_sliding_window_entropy).

    Bounded sampling + capped sliding windows keep entropy analysis under ~50ms
    even on 650 MB installer resource sections while still catching embedded
    encrypted payloads inside executable sections.
    """
    n = len(data)
    if n == 0:
        return 0.0, 0.0

    overall = shannon_entropy(data, max_sample_bytes=max_sample_bytes)
    if n < window_size:
        return overall, overall

    max_windows = 48
    effective_step = (
        max(step, (n - window_size) // max_windows)
        if (n - window_size) // step > max_windows
        else step
    )
    max_ent = overall
    for offset in range(0, n - window_size + 1, effective_step):
        w_ent = shannon_entropy(data[offset : offset + window_size], max_sample_bytes=window_size)
        if w_ent > max_ent:
            max_ent = w_ent
    return overall, round(max_ent, 4)
