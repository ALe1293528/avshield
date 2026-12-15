"""M4 — 编译伪装（Phase 1：mingw 编译 + windres 图标/版本信息资源伪装）。

工具链：MinGW-w64 GCC 16.2.0（x86_64 + i686 全套含
windres/objcopy/strip）；`x86_64-w64-mingw32-gcc x.c -mwindows -s` 产出 x64 PE；
图标嵌入 windres .rc→.o ✅；VERSIONINFO 版本信息伪装 ✅。

编译成功判定：stderr 含 "error:"（掩日实证的简单可靠方案），错误文本逐条收集回喂 AI(M3)。
Phase 1 新增：
  · compile_project()：多源文件 + 可选资源 .o + 自定义 flags 一次链接；
  · build_resource()：.rc + .ico → windres → res.o（资源伪装编译期注入）；
  · gen_icon()：程序生成 32x32 32bpp ICO（多态性来源之一）。
"""
from __future__ import annotations

import secrets
import subprocess
from dataclasses import dataclass
from pathlib import Path

MINGW_X64 = "x86_64-w64-mingw32-gcc"
MINGW_X86 = "i686-w64-mingw32-gcc"
WINDRES_X64 = "x86_64-w64-mingw32-windres"


class BuildError(Exception):
    pass


@dataclass
class BuildResult:
    ok: bool
    exe_path: str | None
    cmd: str
    errors: list       # ["... error: ...", ...]（回喂 M3 自修复）
    stdout_tail: str = ""


class PEBuilder:
    """Phase 1 实现：单文件/多文件 C → x64 PE + 资源伪装。"""

    def compile_c(self, src: str | Path, out_exe: str | Path,
                  gui: bool = True, extra: tuple = (), timeout_s: int = 120) -> BuildResult:
        """Phase 0 兼容入口（-mwindows -s）。Phase 1 流程请用 compile_project。"""
        src, out_exe = Path(src), Path(out_exe)
        if not src.exists():
            raise BuildError(f"源码不存在: {src}")
        cmd = [MINGW_X64, str(src), "-o", str(out_exe)]
        if gui:
            cmd.append("-mwindows")
        cmd += ["-s", *extra]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        errors = [ln for ln in (r.stderr or "").splitlines() if "error:" in ln]
        ok = r.returncode == 0 and out_exe.exists() and out_exe.stat().st_size > 0
        return BuildResult(ok=ok,
                           exe_path=str(out_exe) if ok else None,
                           cmd=" ".join(cmd), errors=errors,
                           stdout_tail=(r.stderr or "")[-300:])

    # ── Phase 1 ────────────────────────────────────────────────────────
    def compile_project(self, sources: list, out_exe: str | Path,
                        res_obj: str | Path | None = None,
                        static: bool = True, gui: bool = False,
                        extra: tuple = (), cwd: str | Path | None = None,
                        timeout_s: int = 120) -> BuildResult:
        """多源文件链接为 x64 PE。

        static=True 链 CRT 静态库（导入表最小化）；gui=False 保持 console 子系统
        （samples/pe_check.py 的结构自检要求 Subsystem=3）。
        """
        out_exe = Path(out_exe)
        cmd = [MINGW_X64, *[str(s) for s in sources]]
        if res_obj is not None:
            cmd.append(str(res_obj))
        cmd += ["-o", str(out_exe)]
        if static:
            cmd.append("-static")
        if gui:
            cmd.append("-mwindows")
        cmd += ["-s", *extra]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, cwd=cwd)
        errors = [ln for ln in (r.stderr or "").splitlines() if "error:" in ln]
        ok = r.returncode == 0 and out_exe.exists() and out_exe.stat().st_size > 0
        return BuildResult(ok=ok,
                           exe_path=str(out_exe) if ok else None,
                           cmd=" ".join(cmd), errors=errors,
                           stdout_tail=(r.stderr or "")[-400:])

    def build_resource(self, rc: str | Path, out_obj: str | Path,
                       cwd: str | Path | None = None,
                       timeout_s: int = 60) -> str:
        """windres：.rc(+.ico) → COFF res.o。返回 res.o 路径；失败抛 BuildError。"""
        rc, out_obj = Path(rc), Path(out_obj)
        if not rc.exists():
            raise BuildError(f"资源脚本不存在: {rc}")
        r = subprocess.run([WINDRES_X64, str(rc), "-O", "coff", "-o", str(out_obj)],
                           capture_output=True, text=True, timeout=timeout_s, cwd=cwd)
        if r.returncode != 0 or not out_obj.exists():
            raise BuildError(f"windres 失败(rc={r.returncode}): {(r.stdout + r.stderr)[-400:]}")
        return str(out_obj)

    @staticmethod
    def gen_icon(path: str | Path, size: int = 32) -> str:
        """程序生成 32x32 32bpp ICO（BMP-in-ICO 标准结构）。

        每次生成像素随机 → 资源层数据哈希不同（多态性来源之一）。
        结构: ICONDIR(6B) + ICONDIRENTRY(16B) + BITMAPINFOHEADER(40B)
              + XOR 掩码(size*size*4, 底部朝上) + AND 掩码(size 行 × 4B)。
        """
        import struct

        size = int(size)
        path = Path(path)
        rng = secrets.SystemRandom()
        # XOR 掩码：BGRA 行（位图行自底向上存储）
        rows = []
        for _y in range(size):
            row = bytearray()
            for _x in range(size):
                b = rng.randrange(256); g = rng.randrange(256); rr = rng.randrange(200, 256)
                row += bytes((b, g, rr, 0xFF))
            rows.append(bytes(row))
        xor = b"".join(reversed(rows))          # 自底向上
        and_mask = b"\x00" * (size * 4)         # 全不透明

        icondir = struct.pack("<HHH", 0, 1, 1)          # reserved, type=icon, count=1
        entry = struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32,
                            40 + len(xor) + len(and_mask), 22)
        bmp = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32,
                          0, len(xor) + len(and_mask), 0, 0, 0, 0)
        path.write_bytes(icondir + entry + bmp + xor + and_mask)
        return str(path)
