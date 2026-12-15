"""M5 — 检测反馈闭环（Phase 0：ClamAV 全量扫描 + yara 规则调用接口）。

- ClamAV clamscan 封装：全量病毒库（AVSHIELD_CLAMDB），EICAR 实测可检出；
- yara CLI 封装：自定义规则做回归测试/归因（检出定位 ThreatCheck 式二分 → Phase 2）；
- 边界：ClamAV 覆盖静态特征，不代表国内杀软动态检测（那是 M6 的职责）。
"""
from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from . import config


class ScanError(Exception):
    pass


@dataclass
class ClamScanReport:
    rc: int                      # 0=全部干净 1=有检出 2=引擎错误
    results: dict = field(default_factory=dict)   # {path: None(OK) | "签名名"}
    infected: list = field(default_factory=list)  # [(path, 签名)]
    stdout_tail: str = ""
    engine_version: str = ""


class ClamAVScanner:
    def __init__(self, clamscan: str | None = None, db_dir: str | Path | None = None):
        self.clamscan = clamscan or config.resolve_clamscan()
        self.db_dir = Path(db_dir) if db_dir else config.resolve_clamdb()

    def engine_version(self) -> str:
        try:
            r = subprocess.run([self.clamscan, "--version"],
                               capture_output=True, text=True, timeout=30)
            return (r.stdout or r.stderr).strip().splitlines()[0]
        except Exception as e:
            return f"<版本获取失败: {e}>"

    def scan(self, paths, timeout_s: int = 600) -> ClamScanReport:
        """全量扫描（--no-summary，逐文件解析 OK / FOUND 行）。"""
        paths = [str(Path(p).resolve()) for p in paths]
        for p in paths:
            if not Path(p).exists():
                raise ScanError(f"待扫描文件不存在: {p}")
        cmd = [self.clamscan, "-d", str(self.db_dir), "--no-summary", "--stdout", *paths]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        except subprocess.TimeoutExpired:
            raise ScanError(f"clamscan 超时(>{timeout_s}s)")
        if r.returncode not in (0, 1):
            raise ScanError(f"clamscan 引擎错误(rc={r.returncode}): {(r.stdout + r.stderr)[-400:]}")

        report = ClamScanReport(rc=r.returncode, engine_version=self.engine_version())
        for line in r.stdout.splitlines():
            line = line.strip()
            for p in paths:
                # 行格式 "<path>: OK" 或 "<path>: <签名> FOUND"（path 已 resolve 过）
                if line.startswith(p + ":"):
                    tail = line[len(p) + 1:].strip()
                    if tail == "OK":
                        report.results[p] = None
                    elif tail.endswith("FOUND"):
                        sig = tail[:-5].strip()
                        report.results[p] = sig
                        report.infected.append((p, sig))
                    break
        report.stdout_tail = r.stdout.strip()[-800:]
        return report


@dataclass
class YaraMatch:
    rule: str
    target: str
    meta: dict = field(default_factory=dict)
    strings: list = field(default_factory=list)   # ["0x10:$a: \"...\""]


class YaraScanner:
    def __init__(self, yara_bin: str | None = None, rules_dir: str | Path | None = None):
        self.yara = yara_bin or config.resolve_yara()
        self.rules_dir = Path(rules_dir) if rules_dir else config.RULES_DIR

    def scan(self, target: str | Path, rule_file: str | Path) -> list[YaraMatch]:
        """yara <rule_file> <target>。返回命中列表（空=未命中）。

        CLI 退出码：0=有命中 1=无命中 2=规则/引擎错误。
        解析 --print-meta/--print-strings 的输出。
        """
        target, rule_file = Path(target), Path(rule_file)
        if not rule_file.exists():
            raise ScanError(f"yara 规则文件不存在: {rule_file}")
        if not target.exists():
            raise ScanError(f"扫描目标不存在: {target}")
        cmd = [self.yara, "--print-strings", "--print-meta", str(rule_file), str(target)]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        except subprocess.TimeoutExpired:
            raise ScanError("yara 超时")
        if r.returncode == 1:
            return []
        if r.returncode != 0:
            raise ScanError(f"yara 错误(rc={r.returncode}): {(r.stdout + r.stderr)[-400:]}")

        # yara 4.6 输出格式（--print-meta 时 meta 内联在匹配行方括号里）：
        #   RuleName [k="v",k2="v2"] /abs/path/target
        #   0x2200:$m1: matched-string
        matches: list[YaraMatch] = []
        cur: YaraMatch | None = None
        tstr, tname = str(target), target.name
        for line in r.stdout.splitlines():
            s = line.strip()
            if not s:
                cur = None
                continue
            if s.startswith("0x"):                      # 字符串命中行
                if cur is not None:
                    cur.strings.append(s)
                continue
            parts = s.rsplit(" ", 1)                    # 匹配行：尾部是目标路径
            if len(parts) == 2 and (parts[1] == tstr or Path(parts[1]).name == tname):
                head = parts[0]
                if head.endswith("]"):                 # "RuleName [meta...]"
                    i = head.rfind(" [")
                    cur = YaraMatch(rule=head[:i] if i > 0 else head, target=parts[1])
                    cur.meta["inline"] = head[i + 2:-1] if i > 0 else ""
                else:
                    cur = YaraMatch(rule=head, target=parts[1])
                matches.append(cur)
        return matches
