"""avshield 配置解析。

优先级：环境变量 > 内置默认。所有项均可被 env 覆盖，便于迁移。
AI 两路：主力（Anthropic 兼容端点）→ 备用 DeepSeek 官方 anthropic 端点。
"""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent  # avshield/
TASK_DIR = PROJECT_ROOT.parent                           # 任务工作目录
TOOLS_DIR = PROJECT_ROOT / "tools"
RULES_DIR = PROJECT_ROOT / "rules"

# ── 实测坑的硬约束 ─────────────────────────────────────────────
MIN_MAX_TOKENS = 1024   # 主力模型会先输出 thinking 块，max_tokens<1024 会截断到只剩 thinking 无正答
MAX_ATTEMPTS_PER_ROUTE = 2  # 同一任务每路重试 ≤ 2


# ── AI 路由 ─────────────────────────────────────────────────────
@dataclass
class AIRoute:
    name: str                 # 展示名（唯一）
    base_url: str             # 不含 /v1/messages
    api_key: str
    model: str
    timeout_s: float           # 单请求（读）超时；主力 60s
    connect_timeout_s: float = 10.0
    max_attempts: int = MAX_ATTEMPTS_PER_ROUTE
    note: str = ""


def resolve_routes() -> list[AIRoute]:
    """两路降级链（优先级即返回顺序）。凭据一律来自环境变量。"""
    routes: list[AIRoute] = []

    # 路1 主力：Anthropic 兼容端点（自建/中转均可）
    base = os.environ.get("ANTHROPIC_BASE_URL") or ""
    key = os.environ.get("ANTHROPIC_AUTH_TOKEN") or ""
    model = (
        os.environ.get("AVSHIELD_MODEL_PRIMARY")
        or os.environ.get("ANTHROPIC_DEFAULT_SONNET_MODEL")
        or "glm-5.3-flash"
    )
    routes.append(AIRoute(
        name="primary", base_url=base.rstrip("/"), api_key=key, model=model,
        timeout_s=60.0,
        note="主力；实测默认输出 thinking 块(调度层剥离只取 text)，max_tokens 强制≥1024",
    ))

    # 路2 备用：DeepSeek 官方 anthropic 端点（响应极快，适合自修复多轮）
    ds_base = os.environ.get("AVSHIELD_DEEPSEEK_BASE") or "https://api.deepseek.com/anthropic"
    ds_key = os.environ.get("DEEPSEEK_API_KEY") or ""
    routes.append(AIRoute(
        name="deepseek", base_url=ds_base.rstrip("/"), api_key=ds_key,
        model=os.environ.get("AVSHIELD_MODEL_DEEPSEEK") or "deepseek-flash",
        timeout_s=60.0,
        note="备用；主力超时/失败即切",
    ))

    return routes


# ── 工具路径 ────────────────────────────────────────────────────
def resolve_donut_src_dir() -> Path:
    d = Path(os.environ.get("AVSHIELD_DONUT_DIR") or (TOOLS_DIR / "donut_v0.9.2"))
    return d


def resolve_clamscan() -> str:
    return os.environ.get("AVSHIELD_CLAMSCAN") or shutil.which("clamscan") or "/opt/homebrew/bin/clamscan"


def resolve_yara() -> str:
    return os.environ.get("AVSHIELD_YARA") or shutil.which("yara") or "/opt/homebrew/bin/yara"


def resolve_clamdb() -> Path:
    """ClamAV 病毒库。查找顺序：AVSHIELD_CLAMDB > tools/clamav_db > 任务目录 clamdb。"""
    env = os.environ.get("AVSHIELD_CLAMDB")
    if env:
        return Path(env)
    local = TOOLS_DIR / "clamav_db"
    if (local / "main.cvd").exists():
        return local
    for cand in (TASK_DIR / "clamdb", TASK_DIR / "i4" / "clamdb"):
        if (cand / "main.cvd").exists():
            return cand
    return TASK_DIR / "clamdb"


# ── M6 可用性测试环境常量（Phase 0 只登记路径，不执行）────────────
VMRUN_BIN = "/Applications/VMware Fusion.app/Contents/Library/vmrun"
VMX_PATH = os.environ.get("AVSHIELD_VMX", "")
