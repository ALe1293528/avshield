"""M6 — 可用性测试闭环（Phase 0：接口占位 + vmrun 环境常量登记；Phase 1 实现基础链路）。

路径：vmrun 启动 VM → copyFileFromHostToGuest 复制 → runProgramInGuest
执行 → 结果回收 → 快照恢复。

注意：目标 VM 磁盘已加密时 vmrun 操作需要凭据——实现时经安全途径读取
（如系统钥匙串），不要把密码硬编码进仓库。
"""
from __future__ import annotations

from dataclasses import dataclass

from .config import VMRUN_BIN, VMX_PATH


@dataclass
class VMRunResult:
    ok: bool
    rc: int
    stdout: str
    stderr: str
    took_s: float


class VMUsabilityRunner:
    """Phase 0：仅登记环境与接口契约。Phase 1 实现：复制→执行→退出码断言。"""

    def __init__(self, vmrun_bin: str = VMRUN_BIN, vmx: str = VMX_PATH):
        self.vmrun_bin = vmrun_bin
        self.vmx = vmx

    def _run(self, args: list, timeout_s: int = 300) -> VMRunResult:
        import subprocess, time
        t0 = time.time()
        r = subprocess.run([self.vmrun_bin, *args], capture_output=True, text=True,
                           timeout=timeout_s)
        return VMRunResult(r.returncode == 0, r.returncode, r.stdout.strip(),
                           r.stderr.strip(), time.time() - t0)

    def is_running(self) -> VMRunResult:
        """`vmrun list`（不涉及加密密码，Phase 0 可安全调用）。"""
        return self._run(["list"], timeout_s=60)

    def copy_in(self, host_path: str, guest_path: str):
        """vmrun copyFileFromHostToGuest。Phase 1。"""
        raise NotImplementedError("Phase 1 里程碑：M6 vmrun 基础链路")

    def run_in_guest(self, guest_exe: str, args: tuple = (), wait: bool = True):
        """vmrun runProgramInGuest（wait=True 同步拿退出码）。Phase 1。"""
        raise NotImplementedError("Phase 1 里程碑：M6 vmrun 基础链路")

    def assert_behavior(self, expectations: dict) -> bool:
        """行为断言：远控类→回连 listener 收到连接即过；通用 exe→退出码/产物文件/进程存活。Phase 1。"""
        raise NotImplementedError("Phase 1 里程碑：M6 行为断言")
