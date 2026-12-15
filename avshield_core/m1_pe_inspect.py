"""M1 — 输入分析：PE 体检与转换决策（Phase 0：基础体检；决策树 Phase 1 完善）。

用 pefile 做 PE 结构体检：架构/位宽/子系统/.NET 判定/节区熵/导入表/加壳启发，
输出供 M2 选择转换路线（.NET→Assembly.Load / 原生→donut / 未知壳→拒绝）。
"""
from __future__ import annotations

from pathlib import Path

import pefile

from .utils import sha256_file, shannon_entropy


class PEError(Exception):
    """输入不是有效 PE 或无法解析。"""


_MACHINE = {
    0x014C: "i386", 0x8664: "AMD64(x64)", 0x01C0: "ARM", 0xAA64: "ARM64",
}
_SUBSYSTEM = {
    1: "NATIVE", 2: "WINDOWS_GUI", 3: "WINDOWS_CUI", 9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION", 14: "XBOX",
}


def import_dlls(path: str | Path) -> list[str]:
    """仅提取导入表 DLL 名（小写）。Phase 1 供导入表白名单检查。"""
    try:
        pe = pefile.PE(str(path), fast_load=True)
    except pefile.PEFormatError as e:
        raise PEError(f"PE 解析失败: {e}")
    try:
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return []
        return sorted({entry.dll.decode(errors="replace").lower()
                       for entry in pe.DIRECTORY_ENTRY_IMPORT})
    finally:
        pe.close()


def inspect(path: str | Path) -> dict:
    """PE 体检，返回结构化报告 dict。非 PE 抛 PEError。"""
    p = Path(path)
    if not p.exists():
        raise PEError(f"文件不存在: {p}")
    head = p.open("rb").read(2)
    if head != b"MZ":
        raise PEError(f"非 PE 文件（无 MZ 头）: {p.name}")

    try:
        pe = pefile.PE(str(p), fast_load=False)
    except pefile.PEFormatError as e:
        raise PEError(f"PE 解析失败: {e}")

    try:
        is64 = pe.OPTIONAL_HEADER.Magic == 0x20B
        machine = _MACHINE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))

        # .NET 判定：COM 描述符目录(索引14)存在且有效
        dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]  # IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR
        dotnet = bool(dd.VirtualAddress and dd.Size)

        sections = []
        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode(errors="replace")
            sections.append({
                "name": name,
                "raw_size": s.SizeOfRawData,
                "entropy": round(s.get_entropy(), 3),
            })

        imports: dict[str, list[str]] = {}
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTARY_ENTRY_IMPORT if False else pe.DIRECTORY_ENTRY_IMPORT:
                funcs = []
                for imp in entry.imports[:40]:   # 每 DLL 最多列 40 个
                    funcs.append(imp.name.decode(errors="replace") if imp.name else f"ord{imp.ordinal}")
                imports[entry.dll.decode(errors="replace")] = funcs

        # 加壳/异常启发
        sec_names = " ".join(s["name"] for s in sections).upper()
        packed_hints = []
        if "UPX" in sec_names:
            packed_hints.append("UPX 段名")
        if sections and max(s["entropy"] for s in sections) > 7.2:
            packed_hints.append("高熵节区(>7.2)")
        report = {
            "file": str(p),
            "size": p.stat().st_size,
            "sha256": sha256_file(p),
            "machine": machine,
            "bits": 64 if is64 else 32,
            "subsystem": _SUBSYSTEM.get(pe.OPTIONAL_HEADER.Subsystem, pe.OPTIONAL_HEADER.Subsystem),
            "entry_point_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "dotnet": dotnet,
            "sections": sections,
            "imports": imports,
            "packed_hints": packed_hints,
            "whole_entropy": round(shannon_entropy(p.read_bytes()), 3),
        }

        # Phase 0 决策树雏形（Phase 1 完善为拒绝/降级路径）
        if dotnet:
            report["m2_route"] = "donut(.NET → Assembly.Load 路线)"
        else:
            report["m2_route"] = "donut(原生 PE → in-memory PE loader)"
        return report
    finally:
        pe.close()
