"""m8_vmpack.py — VMProtect 加壳阶段（avshield 第 8 阶段）。

把收敛后的免杀产物用 VMProtect demo（本机 tools/vmprotect/，macOS universal
CLI，arm64 原生跑）加壳：

模式（由 CLI --vmp 或 pipeline vmp_mode 决定）：
- "pack"  —— 无项目文件打包（demo 实证：Loading→Compiling→Saving→Packing，
             原始镜像全部段被压缩进 VMP 加载 stub，明文 donut 特征消失）。
- "full"  —— SDK 标记模式：产物由 M4 以 VMProtectSDK64 链接生成 *.sdk.exe
             （源内 VMProtectBeginVirtualization/End 包核心段 ＋ 壳内
             VMProtectIsDebuggerPresent 反调试），CLI 用 .vmp 项目文件走
             Virtualization+Packing（本机实证：Loading [V] marker → 编译成功）。

验证口径（诚实原则，本机 harness=wine11 的边界全部如实标注）：
- 结构层：产物存在/为 PE32+/导入表不再含 VMProtectSDK64.dll（标记吸收）/体积变化；
- 引擎层：VMP 产物必须过 ClamAV+yara 扫描 CLEAN（m5 复扫）；不过则弃用 VMP
  产物，保留未加壳版并在报告标注原因；
- 运行层：VMP 3.12 demo 壳运行时与 wine11 不兼容（官方 MinGW 示例同样
  rc=222 / NtRaiseHardError 0x50000018），宿主热运行不可验证 —— 字段
  host_run_verification="unavailable(wine)"，壳级反调试留待真机；
  可在 Wine 下验证的动态规避守卫在未加壳产物上由 m9 差分实证。

工具解析顺序（resolve_tool）：
  AVSHIELD_VMP_CLI 环境变量 → tools/vmprotect/VMProtect Demo.app 内 CLI。
仅限授权渗透测试场景使用。
"""
from __future__ import annotations

import re
import shutil
import subprocess
import time
from pathlib import Path

from avshield_core.utils import sha256_file


def now_iso() -> str:
    import datetime
    return datetime.datetime.now().isoformat(timespec="seconds")

_TOOL_DIR = Path(__file__).resolve().parents[1] / "tools" / "vmprotect"
_MAC_CLI = _TOOL_DIR / "VMProtect Demo.app" / "Contents" / "MacOS" / "vmprotect_con"
_SDK_H = _TOOL_DIR / "linux" / "Include" / "C" / "VMProtectSDK.h"
_SDK_LIB = _TOOL_DIR / "linux" / "libVMProtectSDK64.a"

#: wine 下已实证不兼容（demo 3.12 + wine11 → NtRaiseHardError 0x50000018）。
HOST_RUN_NOTE = (
    "VMP 壳运行时与 wine11 不兼容（官方 MinGW 示例同样 rc=222 / "
    "NtRaiseHardError 0x50000018）；宿主仅能做结构层与引擎层验证"
)


def resolve_tool() -> Path | None:
    """"vmprotect_con" 位置：AVSHIELD_VMP_CLI → tools 里的 macOS demo."""
    import os
    env = os.environ.get("AVSHIELD_VMP_CLI")
    if env and Path(env).is_file():
        return Path(env)
    if _MAC_CLI.is_file():
        return _MAC_CLI
    return None


def sdk_assets() -> tuple[Path, Path] | None:
    """(VMProtectSDK.h, libVMProtectSDK64.a)：m4 生成 *.sdk.exe 时需要。"""
    if _SDK_H.is_file() and _SDK_LIB.is_file():
        return _SDK_H, _SDK_LIB
    return None


def write_project(input_path: Path, out_dir: Path) -> Path:
    """生成 .vmp 项目文件：标记自动识别 + 压缩（markers 由 SDK 调用点识别）。"""
    proj = out_dir / "vmp_project.vmp"
    proj.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<Document Version="3">\n'
        "\t<Protection>\n"
        f'\t\t<Primary><![CDATA[{input_path.name}]]></Primary>\n'
        '\t\t<Option SDK="1" Compression="1"/>\n'
        "\t</Protection>\n"
        "</Document>\n",
        encoding="utf-8",
    )
    return proj


def pack(product: Path, mode: str = "full", timeout_s: int = 300,
         workdir: Path | None = None) -> dict:
    """对产物加壳。mode: "pack" | "full" | "auto"。

    auto = 有 SDK 资产与 *.sdk.exe 输入时走 full，否则 pack。
    返回 dict（写 report.json 的 vmprotect 段）：tool/mode/input/output/
    size_delta/sha256/invocations/import_clean/host_run_verification/skipped。
    打包失败不抛异常 —— 返回 status="failed"（附带 CLI 输出），由上层决定回退。
    """
    cli = resolve_tool()
    rep: dict = {
        "module": "m8_vmpack", "generated_at": now_iso(),
        "tool": str(cli) if cli else None,
        "mode": mode, "host_run_verification": HOST_RUN_NOTE,
    }
    if cli is None:
        rep.update({"status": "skipped",
                    "reason": "未找到 vmprotect_con（AVSHIELD_VMP_CLI 或 tools/vmprotect）"})
        return rep
    product = Path(product).resolve()
    out_dir = workdir or product.parent
    sdk = (product.parent / (product.stem + ".sdk.exe"))
    if mode in ("auto", "full") and not (sdk_assets() and sdk.is_file()):
        rep["mode"] = "pack"       # 降级并记录
    if mode == "off":
        rep.update({"status": "skipped", "reason": "vmp_mode=off"})
        return rep

    input_path = sdk if (rep["mode"] == "full" and sdk.is_file()) else product
    if rep["mode"] == "pack":
        input_path = product
    rep["input"] = str(input_path)
    out = product.parent / (product.stem + ".vmp.exe")
    out.unlink(missing_ok=True)
    out = out.resolve()

    argv = [str(cli), input_path.name, out.name]
    if rep["mode"] == "full":
        proj = write_project(input_path, out_dir)
        rep["project"] = str(proj)
        argv += ["-pf", proj.name]
    t0 = time.time()
    try:
        p = subprocess.run(argv, cwd=str(input_path.parent), capture_output=True,
                           text=True, timeout=timeout_s)
        log = (p.stdout or "") + (("\n---stderr---\n" + p.stderr) if p.stderr else "")
    except subprocess.TimeoutExpired:
        rep.update({"status": "failed", "reason": f"CLI 超时 {timeout_s}s"})
        rep["cli_output"] = "TIMEOUT"
        return rep
    rep["cli_output"] = log[-1200:]
    rep["took_s"] = round(time.time() - t0, 2)

    if not out.is_file() or out.stat().st_size == 0:
        rep["status"] = "failed"
        rep["reason"] = "CLI 未产出文件"
        return rep
    ok_compile = re.search(r"Compilation completed", log) is not None
    marked = re.search(r"Loading \[V\]", log) is not None
    imp = _imports(out)
    rep.update({
        "status": "packed",
        "output": str(out),
        "size_in": product.stat().st_size,
        "size_out": out.stat().st_size,
        "sha256": sha256_file(out),
        "compile_completed": ok_compile,
        "virtualization_markers": marked,
        "import_clean": ("VMProtectSDK64.dll" not in imp),
        "imports": imp[:8],
    })
    return rep


def _imports(pe_path: Path) -> list[str]:
    """列导入 DLL 名（x86_64-w64-mingw32-objdump 轻量解析；失败返回空）。"""
    exe = shutil.which("x86_64-w64-mingw32-objdump")
    if not exe:
        return []
    try:
        p = subprocess.run([exe, "-p", str(pe_path)], capture_output=True,
                           text=True, timeout=60)
        return re.findall(r"DLL Name: ([^\r\n]+)", p.stdout or "")
    except Exception:
        return []
