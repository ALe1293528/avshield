"""M2 — 载荷处理（Phase 0：donut 集成，exe→shellcode）。

donut v0.9.2 源码 vendored 于 tools/donut_v0.9.2/（来源：
github.com/TideSec/BypassAntiVirus 仓库 tools/donut_v0.9.2_release.zip）。

关键事实（2026-12-14 本机实测）：donut 生成器源码（donut.c/hash.c/encrypt.c/payload/clib.c）
可在 macOS 本机直接编译（默认 Makefile 即 gcc 目标），产物 `donut` 直接本机运行——
生成 shellcode 是纯计算过程，无需 Windows/wine/VM。Makefile.mingw 为交叉编译选项。

Phase 1 计划：donut 之后接多层随机加密 → UUID/IPv4 伪装 → capstone 指令级 patch。
"""
from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from . import config
from .utils import shannon_entropy, sha256_bytes, hex_preview


class DonutError(Exception):
    pass


@dataclass
class DonutResult:
    output_path: str
    size: int
    sha256: str
    entropy: float
    arch: str
    cmdline: str
    took_s: float
    head_hex: str


class DonutConverter:
    """donut CLI 封装。二进制缺失时自动用 cc 按官方 Makefile 命令本机编译。"""

    #: 官方 Makefile 的 gcc 目标命令（仅把 gcc 换成 cc，实测通过）
    BUILD_CMD = ["cc", "-Wall", "-fpack-struct=8", "-DDONUT_EXE", "-I", "include",
                 "donut.c", "hash.c", "encrypt.c", "payload/clib.c", "-o", "donut"]

    ARCH_MAP = {"x86": "1", "amd64": "2", "both": "3"}  # donut -a 参数

    def __init__(self, src_dir: Path | None = None):
        self.src_dir = Path(src_dir) if src_dir else config.resolve_donut_src_dir()

    @property
    def binary(self) -> Path:
        return self.src_dir / "donut"

    def ensure_binary(self, rebuild: bool = False) -> Path:
        if self.binary.exists() and not rebuild:
            return self.binary
        if not (self.src_dir / "donut.c").exists():
            raise DonutError(f"donut 源码缺失: {self.src_dir}")
        r = subprocess.run(self.BUILD_CMD, cwd=self.src_dir, capture_output=True, text=True)
        if r.returncode != 0 or not self.binary.exists():
            raise DonutError(f"donut 编译失败: {r.stderr[-500:]}")
        return self.binary

    def convert(self, input_path: str | Path, arch: str = "amd64",
                out_path: str | Path | None = None, extra_args: tuple = (),
                timeout_s: int = 120) -> DonutResult:
        """EXE/DLL/.NET/VBS/JS/XSL → shellcode。

        arch: x86/amd64/both（默认 amd64，对应 donut -a 2）
        out_path 缺省为 <input>.donut_<arch>.bin
        """
        input_path = Path(input_path)
        if not input_path.exists():
            raise DonutError(f"输入文件不存在: {input_path}")
        if arch not in self.ARCH_MAP:
            raise DonutError(f"未知架构 {arch}，可选: {list(self.ARCH_MAP)}")
        if out_path is None:
            out_path = input_path.with_name(f"{input_path.stem}.donut_{arch}.bin")
        out_path = Path(out_path)
        binary = self.ensure_binary()

        cmd = [str(binary), "-f", str(input_path), "-o", str(out_path),
               "-a", self.ARCH_MAP[arch], *extra_args]
        t0 = time.time()
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        took = time.time() - t0
        if r.returncode != 0 or not out_path.exists() or out_path.stat().st_size == 0:
            raise DonutError(f"donut 转换失败(rc={r.returncode}): {(r.stdout + r.stderr)[-500:]}")
        data = out_path.read_bytes()
        return DonutResult(
            output_path=str(out_path),
            size=len(data),
            sha256=sha256_bytes(data),
            entropy=round(shannon_entropy(data), 3),
            arch=arch,
            cmdline=" ".join(cmd),
            took_s=round(took, 2),
            head_hex=hex_preview(data),
        )
