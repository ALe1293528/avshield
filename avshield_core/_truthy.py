"""_truthy.py — avshield 内部宽松布尔解析小工具（m3/m8/m9 共用）。"""
from __future__ import annotations


def truthy(v) -> bool:
    """宽松真值：'true'/'1'/'yes'/'on' → True（AI 常给字符串布尔）。"""
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "yes", "on")
    return bool(v)


def falsy(v) -> bool:
    return not truthy(v)
