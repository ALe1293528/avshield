"""m9_dynamic.py — 动态检测规避与宿主侧动态面回归（avshield 第 9 阶段）。

两个职责：
1) 生成侧 —— 维护“动态规避技术目录”（反调试 / 反沙箱指纹）。策略字段
   anti_debug / sandbox_avoid 由 M3 AI 与确定性模板注入（C 渲染在 m3_ai_engine
   模板里），本模块负责目录、溯源标注与验证口径。
2) 验证侧 —— 对收敛产物做宿主侧动态面回归（wine 环境，实测机制已验证）：
   c1  干净环境可用性：复用 m6_host_assert.run_availability_assertion，必须 PASS；
   c2  调试环境行为抑制：经 winedbg 启动（PEB.BeingDebugged=TRUE），带 anti_debug
       守卫的载荷应静默退出且无行为面（A 系 marker 不落地 / B 系零 C2 事件）；
       未启用 anti_debug 时记 not_applied（不判定、不扣分）。
       —— 机制已用探针差分实证：同一带守卫程序，裸跑 marker=YES，winedbg 下 NO。
   c3  行为面摘要：干净运行在沙箱/EDR 语义下的可见工件（marker 文件、C2 事件）。

判定口径（与 M5/M6 一致的诚实原则）：
- anti_debug 的“生效”由行为差分证明（干净跑有行为 vs 调试跑零行为），不是源码审计；
- sandbox_avoid 的指纹在本机 Wine 无法合成触发（Wine 透传宿主真实 CPU/内存/
  磁盘/开机时长，全部不命中），只标 applied，verified="source-template"；
- VMP 壳级反调试（VMProtectIsDebuggerPresent）属 m8 范畴，壳运行时需真 Windows，
  本机不可热验证 —— 由 m8 报告如实标注。

仅限授权渗透测试场景使用。
"""
from __future__ import annotations

import subprocess
import time
from pathlib import Path

from avshield_core.m6_host_assert import (
    MARKER_NAME,
    classify_kind_loose,
    resolve_c2_target,
    resolve_listener_script,
    resolve_wine_bin,
    resolve_wine_prefix,
    wine_env,
)

#: 每条报告的时间戳（本地秒级 ISO，与 utils 的 sha/entropy 无关）。
def now_iso() -> str:
    import datetime
    return datetime.datetime.now().isoformat(timespec="seconds")

#: 生成侧技术目录（策略字段 → 语义描述，M3 菜单与模板共用）。
DYNAMIC_TECHNIQUES: dict[str, str] = {
    "anti_debug": (
        "反调试：入口 IsDebuggerPresent + CheckRemoteDebuggerPresent 命中即静默退出"
        "（退出码 0、零行为面：不解密载荷、不落文件、不连 C2）"
    ),
    "sandbox_avoid": (
        "反沙箱指纹：GetTickCount(开机<10min)、GetSystemInfo(CPU<2)、"
        "GlobalMemoryStatusEx(物理内存<2GB)、GetDiskFreeSpaceExW(系统盘<60GB)；"
        "仅当 ≥2 项命中才静默退出（保守阈值，单命中继续，避免误伤真实桌面/Wine）"
    ),
}

#: 调试抑制观察窗（秒）：winedbg 下守卫应在窗口内无声退出。
SUPPRESS_WINDOW_S = 45.0

#: VMP 壳产物在本机（wine）无法热运行时的固定说明。
VMP_HOST_RUN_NOTE = (
    "VMP 壳运行时与 wine11 不兼容（NtRaiseHardError 0x50000018，官方 minGW 示例同现）,"
    "宿主无可运行性验证路径；壳级反调试（VMProtectIsDebuggerPresent）留待真机验证"
)


def resolve_winedbg() -> Path:
    """winedbg 路径：AVSHIELD_WINE_BIN 同目录（与 m6 一致的锚定方式）。"""
    wine = resolve_wine_bin()
    dbg = wine.parent / "winedbg"
    return dbg


# ------------------------------------------------------------- winedbg 探针 ---

def _debugged_run(product: Path, timeout_s: float = SUPPRESS_WINDOW_S,
                  cwd: Path | None = None) -> dict:
    """在 winedbg 下启动产物：入口断点后喂 continue，随后等进程退出。

    cwd —— 产物工作目录（A 系 marker/B 系行为面都落在与其断言相同的 scratch
    目录里；不设则继承 python 进程 CWD，会造成差分管不对管——已修）。
    """
    dbg = resolve_winedbg()
    proc = subprocess.Popen(
        [str(dbg), str(product)],
        env=wine_env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        stdin=subprocess.PIPE, text=True,
        cwd=str(cwd) if cwd else None,
    )
    try:
        proc.stdin.write("c\n")   # 过入口断点（wine 对被调试进程在入口暂停）
        proc.stdin.flush()
    except Exception:
        pass
    t0 = time.monotonic()
    tail = ""
    try:
        tail, _ = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        proc.kill()
        tail, _ = proc.communicate()
    elapsed = round(time.monotonic() - t0, 2)
    return {"elapsed_s": elapsed, "process_dead": "has terminated" in tail,
            "head": tail[-300:]}


# ------------------------------------------------------------------ 入口 ---

def run_dynamic_probe(product: Path, kind: str, out_dir: Path,
                      techniques: list[str] | None = None,
                      sources: dict[str, str] | None = None,
                      skip_pristine: bool = False) -> dict:
    """M9 回归入口：干净断言 + 调试抑制差分 + 行为面摘要。

    product/kind/out_dir —— 与 M6H 同语义（kind: 'a'|'b'，scratch= out_dir/avail_assert/kind）；
    techniques/sources —— 本次策略实际启用的动态规避技术（pipeline 传入），
        None 时按 not_applied 处理。
    返回 dict 写入 report.json 的 dynamic 段。
    """
    from avshield_core.m6_host_assert import MARKER_NAME, run_availability_assertion

    product = Path(product)
    out_dir = Path(out_dir)
    r: dict = {
        "module": "m9_dynamic",
        "generated_at": now_iso(),
        "product": str(product),
        "kind": kind,
        "techniques": list(techniques or []),
        "sources": dict(sources or {}),
        "notes": [],
    }

    # ---- c1: 干净环境可用性（M6H 权威断言） ----
    res = run_availability_assertion(product, kind=kind, out_dir=out_dir)
    r["pristine"] = {"passed": res.ok, "took_s": res.took_s,
                     "checks": res.checks, "error": res.error, "meta": res.meta}
    if not res.ok:
        r["notes"].append(f"干净环境断言未过（{res.error or '行为断言失败'}），"
                          "调试差分不判定（inconclusive）")

    scratch = out_dir / "avail_assert" / kind
    dbg = resolve_winedbg()
    if not Path(dbg).is_file():
        r["debug_suppression"] = {"status": "skipped", "reason": f"winedbg 缺失: {dbg}"}
        return r
    if skip_pristine and not res.ok:
        return r

    # ---- c2: 调试环境行为抑制（差分口径） ----
    if "anti_debug" not in r["techniques"]:
        r["debug_suppression"] = {"status": "not_applied",
                                  "note": "本策略未启用 anti_debug 守卫（差分试验无意义，不扣分）"}
    elif not res.ok:
        r["debug_suppression"] = {"status": "inconclusive",
                                  "reason": "c1 未通过，无法建立干净基线"}
    else:
        ok2, obs = _probe_suppressed(product, kind, scratch)
        r["debug_suppression"] = {"status": "done", "expected": "suppressed",
                                  "observed": "suppressed" if ok2 else "executed",
                                  **obs}
        r["notes"].append(("反调试守卫生效：调试环境下行为面被抑制"
                           if ok2 else "调试环境下载荷行为仍在（守卫未抑制）"))

    # ---- c3: 行为面（干净语义下沙箱可见工件，来自 c1 断言元数据） ----
    r["surface"] = _surface_summary(kind, res.meta, scratch, MARKER_NAME)
    return r


def _probe_suppressed(product: Path, kind: str, scratch: Path) -> tuple[bool, dict]:
    """winedbg 差分：A 系看 marker 未落地；B 系带 listener 看零回调事件。

    返回 (suppressed: bool, 观察细节 dict)。
    """
    if kind == "b":
        import sys
        host, port = resolve_c2_target()
        cb = scratch / "cb_events_probe.jsonl"
        ll = scratch / "listener_probe.log"
        cb.unlink(missing_ok=True); ll.unlink(missing_ok=True)
        lout = open(ll, "w")
        lproc = subprocess.Popen(
            [sys.executable, str(resolve_listener_script()),
             "--host", host, "--port", str(port), "--timeout", "45",
             "--idle", "20", "--quit-after", "1", "--out", cb.name],
            cwd=scratch, stdout=lout, stderr=subprocess.STDOUT)
        obs: dict = {"mode": "listener_zero_events", "listener": f"{host}:{port}"}
        d = _debugged_run(product, cwd=scratch)
        obs.update(d)
        try:
            lproc.kill()
        except Exception:
            pass
        lout.close()
        n = 0
        if cb.exists():
            n = sum(1 for x in cb.read_text(errors="replace").splitlines() if x.strip())
        obs["cb_events"] = n
        return (n == 0) and d.get("process_dead", False), obs
    # A 系：marker 干净起跑（产物 CWD 锚定 scratch，与断言同目录才管得住差分）
    marker = scratch / MARKER_NAME
    marker.unlink(missing_ok=True)
    obs = {"mode": "marker_absent"}
    d = _debugged_run(product, cwd=scratch)
    obs.update(d)
    time.sleep(1.0)
    absent = not marker.exists()
    obs["marker_present"] = not absent
    return absent and d.get("process_dead", False), obs


def _surface_summary(kind: str, meta: dict, scratch: Path, marker_name: str) -> dict:
    """c3：沙箱/EDR 语义下干净运行的可见工件摘要（溯源，不做判定）。"""
    s: dict = {"kind": kind}
    if kind == "a":
        m = scratch / marker_name
        s["marker_files"] = [str(m)] if m.exists() else []
        s["prod_exit"] = meta.get("prod_exit", "")
    else:
        s["c2_events"] = meta.get("cb_events", 0)
        s["listener"] = meta.get("listener", "")
        s["prod_exit"] = meta.get("prod_exit", "")
    return s
