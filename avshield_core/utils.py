"""通用工具：熵值计算、哈希、格式化。"""
from __future__ import annotations

import hashlib
import math
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def shannon_entropy(data: bytes) -> float:
    """0.0(均匀重复)~8.0(完全随机)。加密载荷应接近 8.0。"""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    ent = 0.0
    for c in freq:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def hex_preview(data: bytes, limit: int = 48) -> str:
    """前 N 字节的 hex 预览 + 尾部省略标记。"""
    head = data[:limit]
    s = " ".join(f"{b:02x}" for b in head)
    return s + (" ..." if len(data) > limit else "")


def mask_key(key: str) -> str:
    """日志/报告中展示 key 的安全形态：前8后4 + 长度。"""
    if not key:
        return "<empty>"
    if len(key) <= 14:
        return key[:4] + "…" + f"(len={len(key)})"
    return f"{key[:8]}…{key[-4:]} (len={len(key)})"
