"""M6H — host 侧可用性断言（Wine 载体产物行为断言，免杀收敛后自动执行）。

host 侧闭环：免杀产物在 Wine 载体中真实运行，断言行为不变。

  A 系（功能样例 sample_a）：运行产物（无任何参数）→ 写 benign_marker.txt
     （首行 ARTEX-SAMPLE-A）且退出码 42。
  B 系（远控回连样例 sample_b）：运行产物 → 本机 listener
     （samples/c2_listener.py，127.0.0.1:4444）断言 HELLO artex-sample-01
     握手 + PING/ECHO/INFO/EXIT 四条指令往返逐条匹配基线。

内建纪律（实测结论，勿回退）：
  1) 运行产物时绝不能带 mscoree 禁用覆盖 —— 那个覆盖仅限 wineboot 初始化
     防 mono/gecko 弹窗；运行时禁 mscoree = donut stub 必然静默失败。
     本模块从外部环境剥离 WINEPREFIX/WINEDLLOVERRIDES/WINEDEBUG 自建运行环境，
     并内建断言确保覆盖串不含 mscoree。
  2) Wine 会把 argv 透传给载荷 EXE 入口（sample_a argc>1 时 marker 写 argv[1]），
     故 A 系运行一律不传参数，marker 落在断言 scratch 目录当前路径。
  3) B 系 listener 参数：--host 127.0.0.1 --port 4444
     --timeout 90 --idle 30 --quit-after 1 --expect-agent artex-sample-01；
     判定 = listener 退出码 0 + cb_events.jsonl 中握手与四条指令往返逐条匹配。
     INFO 响应含机器相关 host 字段，按 "OK host=" 前缀匹配。

载体/环境解析（env > 内置默认）：
  AVSHIELD_WINE_BIN     默认 任务目录 "Wine Stable.app" 内 wine（macOS bundle）
  AVSHIELD_WINEPREFIX   默认 任务目录 prefix
  AVSHIELD_C2_HOST/PORT 默认 127.0.0.1:4444
  AVSHIELD_C2_LISTENER  默认 samples/c2_listener.py

仅限授权渗透测试场景使用。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import config
from .m5_detect import ScanError, YaraScanner

MARKER_NAME = "benign_marker.txt"
MARKER_MAGIC = "ARTEX-SAMPLE-A"
A_EXIT_CODE = 42
B_AGENT_ID = "artex-sample-01"

# 基线期望（与实测基线逐条一致）
B_EXPECTED_EXCHANGES = [
    ("PING", "OK PONG", "exact"),
    ("ECHO artex-acceptance", "OK artex-acceptance", "exact"),
    ("INFO", "OK host=", "prefix"),        # host 字段机器相关，按前缀
    ("EXIT", "OK BYE", "exact"),
]


# ── 载体/环境解析 ─────────────────────────────────────────────
def resolve_wine_bin() -> Path:
    env = os.environ.get("AVSHIELD_WINE_BIN")
    if env:
        return Path(env).expanduser()
    return (config.TASK_DIR / "i46" / "Wine Stable.app" / "Contents" /
            "Resources" / "wine" / "bin" / "wine")


def resolve_wine_prefix() -> Path:
    env = os.environ.get("AVSHIELD_WINEPREFIX")
    if env:
        return Path(env).expanduser()
    return config.TASK_DIR / "i46" / "prefix"


def resolve_listener_script() -> Path:
    env = os.environ.get("AVSHIELD_C2_LISTENER")
    if env:
        return Path(env).expanduser()
    return config.TASK_DIR / "samples" / "c2_listener.py"


def resolve_c2_target() -> tuple[str, int]:
    host = os.environ.get("AVSHIELD_C2_HOST") or "127.0.0.1"
    port = int(os.environ.get("AVSHIELD_C2_PORT") or 4444)
    return host, port


def wine_env() -> dict:
    """运行产物用的 Wine 环境：剥离外部覆盖自建（纪律①，防 mscoree 泄入）。"""
    base = {k: v for k, v in os.environ.items()
            if k not in ("WINEPREFIX", "WINEDLLOVERRIDES", "WINEDEBUG")}
    overrides = "mshtml="      # 只防 gecko/字体弹窗；绝不禁止 mscoree
    assert "mscoree" not in overrides.lower(), "内部不变量：运行覆盖串不得含 mscoree"
    return {**base,
            "WINEPREFIX": str(resolve_wine_prefix()),
            "WINEDLLOVERRIDES": overrides,
            "WINEDEBUG": "-all"}


# ── 样例分型 ─────────────────────────────────────────────────
def classify_kind(input_path: Path) -> str | None:
    """yara 扫描原始输入（回归规则的样例身份串）→ 'a' | 'b' | None。"""
    rules = config.RULES_DIR / "samples_regression.yar"
    hits = [m.rule for m in YaraScanner().scan(input_path, rules)]
    if "ArtexSampleA_Marker" in hits:
        return "a"
    if "ArtexSampleB_Marker" in hits:
        return "b"
    return None


def classify_kind_loose(input_path: Path) -> tuple[str | None, str]:
    """分型兜底：yara 未命中（或规则不可用）时按文件名关键词。"""
    try:
        k = classify_kind(Path(input_path))
        if k:
            return k, "yara 样例身份串命中"
    except ScanError:
        pass
    name = Path(input_path).name.lower()
    if "sample_b" in name:
        return "b", "文件名关键词兜底（yara 未命中）"
    if "sample_a" in name:
        return "a", "文件名关键词兜底（yara 未命中）"
    return None, ""


# ── 断言结果 ─────────────────────────────────────────────────
@dataclass
class AssertResult:
    kind: str                     # a | b
    ok: bool
    product: str = ""
    scratch_dir: str = ""
    took_s: float = 0.0
    checks: list = field(default_factory=list)   # [{name, ok, got, expect}]
    error: str = ""               # 环境级失败原因（产物未执行到断言）
    meta: dict = field(default_factory=dict)     # 运行环境/审计信息

    @property
    def passed(self) -> bool:
        """ok 的别名（m9/pipeline 消费方语义字段）。"""
        return self.ok

    def as_dict(self) -> dict:
        return asdict(self)


def _ck(name: str, ok: bool, got, expect: str = "") -> dict:
    return {"name": name, "ok": bool(ok), "got": str(got)[:500], "expect": expect}


# ── A 系断言 ─────────────────────────────────────────────────
def _assert_a(product: Path, scratch: Path, run_timeout_s: float) -> tuple[bool, list, dict]:
    marker = scratch / MARKER_NAME
    marker.unlink(missing_ok=True)
    cmd = [str(resolve_wine_bin()), str(product)]
    meta: dict = {"argv": "无参数（纪律②：防 Wine argv 透传改写 marker 路径）",
                  "prod_exit": "", "marker": ""}
    t0 = time.time()
    try:
        p = subprocess.run(cmd, cwd=scratch, env=wine_env(), capture_output=True,
                           text=True, timeout=run_timeout_s)
        rc = p.returncode
        (scratch / "out.log").write_text(
            (p.stdout or "") + "\n---STDERR---\n" + (p.stderr or ""), encoding="utf-8")
    except subprocess.TimeoutExpired as e:
        (scratch / "out.log").write_text(
            f"TIMEOUT after {run_timeout_s}s\n{(e.stdout or b'').decode('utf-8', 'replace') if isinstance(e.stdout, bytes) else (e.stdout or '')}",
            encoding="utf-8")
        rc = "TIMEOUT"
    took = round(time.time() - t0, 1)
    meta["prod_exit"] = str(rc)
    if marker.exists():
        content = marker.read_text(errors="replace")
        meta["marker"] = content.strip()[:400]
        magic_line = content.splitlines()[0].strip() if content.strip() else ""
    else:
        meta["marker"] = "(缺)"
        magic_line = None
    checks = [
        _ck("退出码==42", rc == A_EXIT_CODE, rc, "42"),
        _ck("marker 首行", magic_line == MARKER_MAGIC, magic_line or "(缺)", MARKER_MAGIC),
    ]
    ok = all(c["ok"] for c in checks)
    meta["took_s"] = took
    return ok, checks, meta


# ── B 系断言 ─────────────────────────────────────────────────
def _wait_port(host: str, port: int, timeout: float = 10.0) -> bool:
    import socket as _s
    end = time.time() + timeout
    while time.time() < end:
        try:
            with _s.create_connection((host, port), timeout=1.0):
                return True
        except OSError:
            time.sleep(0.3)
    return False


def _assert_b(product: Path, scratch: Path, run_timeout_s: float) -> tuple[bool, list, dict]:
    host, port = resolve_c2_target()
    listener_script = resolve_listener_script()
    listener_log = scratch / "listener.log"
    cb = scratch / "cb_events.jsonl"
    exit_txt = scratch / "listener_exit.txt"
    for old in (cb, exit_txt):
        old.unlink(missing_ok=True)
    meta: dict = {"listener": f"{host}:{port}", "script": "PING/ECHO/INFO/EXIT",
                  "prod_exit": "", "listener_exit": ""}
    cmd_l = [sys.executable, str(listener_script), "--host", host, "--port", str(port),
             "--timeout", "90", "--idle", "30", "--quit-after", "1",
             "--expect-agent", B_AGENT_ID, "--out", cb.name]
    lf = open(listener_log, "w")
    lrc: object = None
    port_up = False
    t0 = time.time()
    try:
        lproc = subprocess.Popen(cmd_l, cwd=scratch, stdout=lf, stderr=subprocess.STDOUT)
        port_up = _wait_port(host, port, timeout=12)
        if not port_up:
            time.sleep(1.0)
            lproc.kill()
            lrc = "KILLED(端口未监听)"
        else:
            # 产物运行（断言 scratch 为 CWD；无参数）
            try:
                p = subprocess.run([str(resolve_wine_bin()), str(product)], cwd=scratch,
                                   env=wine_env(), capture_output=True, text=True,
                                   timeout=run_timeout_s)
                meta["prod_exit"] = str(p.returncode)
                (scratch / "prod_b.log").write_text(
                    (p.stdout or "") + "\n---STDERR---\n" + (p.stderr or ""), encoding="utf-8")
            except subprocess.TimeoutExpired:
                meta["prod_exit"] = "TIMEOUT"
                (scratch / "prod_b.log").write_text(f"TIMEOUT after {run_timeout_s}s", encoding="utf-8")
            try:
                lrc = lproc.wait(timeout=run_timeout_s + 40)
            except subprocess.TimeoutExpired:
                lproc.kill()
                lrc = "TIMEOUT(listener未退出)"
    finally:
        lf.close()
        try:
            exit_txt.write_text(f"LISTENER_EXIT={lrc}", encoding="utf-8")
        except OSError:
            pass
    took = round(time.time() - t0, 1)
    meta["listener_exit"] = str(lrc)
    meta["took_s"] = took

    # 深度核对事件与往返
    events: list[dict] = []
    if cb.exists():
        for line in cb.read_text(errors="replace").splitlines():
            if line.strip():
                events.append(json.loads(line))
    meta["cb_events"] = len(events)
    agent_seen = any(e.get("type") == "handshake" and e.get("agent") == B_AGENT_ID
                     for e in events)
    # 收集目标 agent 的 tx→rx 成对序列
    pairs: list[tuple[str, str]] = []
    cur: str | None = None
    for e in events:
        if e.get("agent") != B_AGENT_ID:
            continue
        if e["type"] == "tx":
            cur = e.get("data") or ""
        elif e["type"] == "rx" and cur is not None:
            pairs.append((cur, e.get("data") or ""))
            cur = None
    meta["pairs"] = pairs
    exchange_checks = []
    for i, (cmd, want, how) in enumerate(B_EXPECTED_EXCHANGES, 1):
        got = f"{pairs[i - 1][1]}" if len(pairs) >= i else "(缺)"
        if how == "exact":
            ok_c = len(pairs) >= i and pairs[i - 1] == (cmd, want)
        else:
            ok_c = len(pairs) >= i and pairs[i - 1][0] == cmd and pairs[i - 1][1].startswith(want)
        exchange_checks.append(_ck(f"往返{i} {cmd.split(' ')[0]}", ok_c,
                                   f"{got!r}", f"{want!r}"))
    checks = [
        _ck("listener 端口", port_up, "监听" if port_up else "未监听(查 listener.log)"),
        _ck("listener 退出码==0", lrc == 0, lrc, "0"),
        _ck("握手 agent", agent_seen,
            f"{next((e.get('agent') for e in events if e.get('type') == 'handshake'), '(无握手)')}",
            B_AGENT_ID),
        *exchange_checks,
    ]
    ok = all(c["ok"] for c in checks)
    return ok, checks, meta


# ── 入口 ─────────────────────────────────────────────────────
def run_availability_assertion(product: Path, kind: str, out_dir: Path,
                               run_timeout_s: float = 120.0) -> AssertResult:
    """对免杀产物执行 host 侧行为断言。kind: 'a'|'b'。

    scratch 落在 <out_dir>/avail_assert/<kind>/，断言汇总 JSON 落
    <out_dir>/avail_assert/assertions.json（追加）。
    """
    product = Path(product).expanduser().resolve()
    t0 = time.time()
    wine = resolve_wine_bin()
    prefix = resolve_wine_prefix()
    scratch = Path(out_dir) / "avail_assert" / kind
    res = AssertResult(kind=kind, ok=False, product=str(product),
                       scratch_dir=str(scratch))
    if not product.exists():
        res.error = f"产物不存在: {product}"
        return res
    if not wine.exists():
        res.error = f"Wine 载体缺失: {wine}（可用 AVSHIELD_WINE_BIN 指定）"
        return res
    if not Path(prefix).exists():
        res.error = f"Wine 前缀缺失: {prefix}（可用 AVSHIELD_WINEPREFIX 指定）"
        return res

    if kind == "a":
        scratch.mkdir(parents=True, exist_ok=True)
        ok, checks, meta = _assert_a(product, scratch, run_timeout_s)
    elif kind == "b":
        if not resolve_listener_script().exists():
            res.error = f"listener 脚本缺失: {resolve_listener_script()}"
            return res
        scratch.mkdir(parents=True, exist_ok=True)
        ok, checks, meta = _assert_b(product, scratch, run_timeout_s)
    else:
        res.error = f"未知分型: {kind}（仅支持 a|b）"
        return res

    res.ok = ok
    res.checks = checks
    res.took_s = round(time.time() - t0, 1)
    res.meta = {"wine_bin": str(wine), "wine_prefix": str(prefix),
                "overrides": "mshtml=(无 mscoree，纪律①)",
                "target": "127.0.0.1:4444" if kind == "b" else "-", **meta}

    try:
        scratch.parent.mkdir(parents=True, exist_ok=True)
        summary_path = scratch.parent / "assertions.json"
        hist = []
        if summary_path.exists():
            try:
                hist = json.loads(summary_path.read_text())
            except (json.JSONDecodeError, ValueError):
                hist = []
        hist.append(res.as_dict())
        summary_path.write_text(json.dumps(hist, ensure_ascii=False, indent=2, default=str),
                                encoding="utf-8")
    except OSError:
        pass
    return res
