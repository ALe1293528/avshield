"""M3 — AI 提示词模板库（Phase 1 可复用资产，AI 职责边界）。

设计依据（掩日/av-evasion-skills 等公开实证）：
  ① AI 只做源码级生成/变异/自修复/策略选择 —— 二进制操作与密钥生成归 Python（CSPRNG）；
  ② 提示词显式写入"不变式"约束（载荷完整性/解密规则/导入表白名单），防 AI 破坏契约；
  ③ 策略输出强制 JSON（可程序化解析），源码输出强制 ```c 围栏（可程序化提取）；
  ④ 检测反馈（ClamAV 签名 + yara 规则命中偏移）结构化回喂，形成"检出→定向升级"闭环。

三段式提示词体系（本模块全部为常量模板，格式化字段用 {placeholder}）：
  STRATEGY_SYSTEM / STRATEGY_USER   —— 变换策略选择（输出 JSON）
  LOADER_SYSTEM / LOADER_USER       —— loader 源码生成（输出 ```c 围栏完整 main.c）
  REPAIR_USER                       —— 编译错误回喂自修复（掩日 Compiler 模式）
仅限授权渗透测试场景使用。
"""
from __future__ import annotations

# ─────────────────────────────────────────────────────────────────────────────
# 策略选择（M3 阶段一：变换菜单 → 严格 JSON）
# ─────────────────────────────────────────────────────────────────────────────
STRATEGY_SYSTEM = """你是 Windows PE 免杀变换策略引擎，仅限授权渗透测试研究用途。
你的职责：阅读目标 PE 画像与上一轮检测反馈，从"变换菜单"中选择一组变换策略，
只输出一个 JSON 对象，禁止输出任何解释文字、markdown 围栏或注释。

变换菜单（键名固定，取值受限）：
  "encrypt":     "raw" | "xor_inc" | "xor4"     # 密文加密方案
  "disguise":    "dwords" | "ipv4"              # 密文在源码中的存储形态
  "api_resolve": "dynamic" | "direct"           # 敏感 API 解析方式（dynamic=运行时 GetProcAddress）
  "string_obf":  true | false                   # 敏感字符串（DLL/API 名）是否编译期混淆
  "junk_code":   0 | 1 | 2 | 3                  # 无害填充函数密度
  "sleep_s":     0-5 的整数                     # 入口反沙箱延时秒数
  "anti_debug":  true | false                   # 反调试：调试器命中即静默退出（行为面可被宿主侧差分实证）
  "sandbox_avoid": true | false                 # 反沙箱多信号指纹：≥2 项命中才退出（保守阈值，避免误伤真机/Wine）
  "resource":    null 或 {"product":"...","company":"...","description":"...","version":"..."}
                                             # 版本信息伪装（ASCII 通用软件名，禁止真实厂商名）
  "rationale":   "一句话中文理由"

硬约束：
  1. 目标是让产物通过 ClamAV 与 yara 自定义回归规则（0 检出）且 PE 结构自检通过。
  2. 有检测反馈时，新策略必须与上一轮不同并升级变换强度（如 raw→xor_inc→xor4，dwords→ipv4）。
  3. "raw" 表示密文即明文，任何对未二次加密载荷的静态规则都会命中——仅在无检出反馈时可用。
  4. 只输出 JSON，键名与取值严格遵守菜单，不要新增键。"""

STRATEGY_USER = """# 目标 PE 画像（M1 体检）
{pe_profile}

# 载荷（donut v0.9.2 exe→shellcode 转换产物）
大小 {sc_size} 字节，整体熵 {sc_entropy}，SHA256 {sc_sha256}

# 本轮信息
轮次：第 {round} 轮（预算 {max_rounds} 轮）

# 已用策略与反馈
{history_block}

请输出本轮变换策略 JSON。"""


def build_history_block(prev_rounds: list) -> str:
    """把历史轮次（策略+检测结果）渲染为结构化反馈文本。

    prev_rounds: [{"round":1, "strategy":{...}, "detections":[{"engine":"yara",
                  "rule":"...","offset":"0x...","string":"..."}],
                  "compile":{"ok":true,"errors":[...]}, "pe_checks":["..."]}]
    """
    if not prev_rounds:
        return "（首轮：尚无历史。注意首轮由系统采用基线策略探测暴露面，本问题通常出现在第 2 轮起。）"
    lines = []
    for r in prev_rounds:
        st = r.get("strategy") or {}
        det = r.get("detections") or []
        parts = [f"第{r['round']}轮 策略={ {k: st.get(k) for k in ('encrypt','disguise','api_resolve','string_obf','junk_code','sleep_s','anti_debug','sandbox_avoid')} }"]
        for d in det:
            parts.append(f"检出[{d.get('engine')}] 规则/签名={d.get('rule')} 偏移={d.get('offset')} 片段={d.get('string')}")
        if not det:
            parts.append("检出：无")
        if r.get("pe_checks"):
            parts.append("PE 自检未过：" + "; ".join(r["pe_checks"]))
        lines.append("  - " + "；".join(parts))
    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# loader 源码生成（M3 阶段二：契约 → 完整可编译 main.c）
# ─────────────────────────────────────────────────────────────────────────────
LOADER_SYSTEM = """你是 Windows x64 C 加载器源码生成引擎，仅限授权渗透测试研究用途。
你的职责：依据"数据契约"与"变换策略"生成完整、可直接编译的单文件 main.c。
只输出一个 ```c 围栏代码块，围栏外不得有任何文字。禁止省略、禁止伪代码。"""

LOADER_USER = """# 数据契约（payload_data.h 由系统生成，你只引用不得重复定义）
  #define PD_TOTAL          明文载荷总字节数
  #define PD_ENC_SCHEME     0 | 1 | 2
      0 = 无加密：密文字节即明文
      1 = 增量异或：plain[i] = enc[i] ^ ((PD_KEY0 + i) & 0xFF)
      2 = 四字节密钥异或：plain[i] = enc[i] ^ PD_KEY(i % 4)（PD_KEY0..PD_KEY3 各为 0-255 宏）
  #define PD_FMT            1 | 2
      1 = 密文存于 static const unsigned int PD_DATA[PD_COUNT]，每 dword 小端含 4 个密文字节
      2 = 密文存于 static const char *PD_IPV4[PD_IPV4_COUNT]，每个字符串"a.b.c.d"按 a,b,c,d
          顺序提供 4 个密文字节（注意最后一组可能不满 4 字节，以 PD_TOTAL 为准）
  （scheme=1/2 时 PD_KEY 宏为密钥；PD_TOTAL 之前的所有密文字节都参与解密）

# 本轮变换策略
{strategy_json}

# main.c 硬性要求（不变式，违反即失败）
  1. 只 #include <windows.h> 与 "payload_data.h"，不引用任何其它头/库。
  2. 运行时把密文按契约还原为恰好 PD_TOTAL 字节的 shellcode（不得多一字节、少一字节）。
  3. 将 shellcode 拷贝到可执行内存并跳转执行（经典模式：分配 RWX→拷贝→函数指针调用；
     允许采用先 RW 拷贝后改 RX 的变体）。
  4. api_resolve="dynamic" 时：VirtualAlloc/VirtualProtect/Sleep 等敏感 API 一律通过
     GetModuleHandleA 或 LoadLibraryA("kernel32.dll") + GetProcAddress 运行时解析后指针调用；
     api_resolve="direct" 时允许直接调用。GetModuleHandleA/GetProcAddress/LoadLibraryA 本身可直接导入。
  5. string_obf=true 时：所有敏感字符串（"kernel32"、"VirtualAlloc" 等）不得以明文出现在
     二进制中——用栈上逐字符构造或编译期异或数组；false 时无此要求。
  6. junk_code=n 时：插入 n 个从未被调用的无害辅助函数（如简化 CRC/伪校验和），不得影响载荷逻辑。
  7. sleep_s>0 时：入口先延时 sleep_s 秒再继续（用解析到的 Sleep）。
  8. 导入表白名单：只允许 kernel32.dll（禁止 ws2_32/gdi32/其它 DLL）。
  9. main 返回 int；成功执行载荷后 return 0。不打印任何信息（保持最小行为面）。
  10. 代码须通过 x86_64-w64-mingw32-gcc -static -s 编译（console 子系统，无 -mwindows）。
  11. 标识符命名要自然（像普通工具代码），不要用 payload/shellcode/run 等直白词根，
      例如用 data_restore/prepare_image/transfer_image 这类中性名。
  12. anti_debug=true 时：入口先调用守卫函数——IsDebuggerPresent() 或
      CheckRemoteDebuggerPresent(GetCurrentProcess(),&dbg) 任一命中即 return 0，
      且不做解密/执行/落盘/连网任何动作（零行为面，静默退出）；false 时不做。
  13. sandbox_avoid=true 时：入口守卫读环境指纹（GetTickCount 开机<10min、
      GetNativeSystemInfo CPU<2、GlobalMemoryStatusEx 物理内存<2GB、
      GetDiskFreeSpaceExA 系统盘<60GB），仅当 ≥2 项同时命中才静默退出；
      单命中必须继续执行（保守阈值，避免误伤真实桌面与 Wine）；false 时不做。
      （守卫不得使用 IsDebuggerPresent 之外的字符串型 API 名拼接；守卫先于解密执行。）

请输出完整 main.c（```c 围栏）。"""


# ─────────────────────────────────────────────────────────────────────────────
# 编译错误回喂自修复（掩日 Compiler 模式：错误逐条收集 → AI 修复）
# ─────────────────────────────────────────────────────────────────────────────
REPAIR_USER = """上一版 main.c 用 x86_64-w64-mingw32-gcc -static -s 编译失败。
编译器错误（逐条）：
{errors_block}

上一版源码：
```c
{prev_source}
```

修复要求：
  1. 修复全部编译错误，同时保持"数据契约"与全部硬性要求（见首轮指令：PD_* 解密规则、
     导入表仅 kernel32、动态解析与字符串混淆要求、junk_code/sleep_s 策略）不变。
  2. 只输出修复后的完整 main.c（```c 围栏），无任何解释文字。"""


# ─────────────────────────────────────────────────────────────────────────────
# 资源伪装元信息（供 M4 生成 .rc；由策略 JSON 中的 resource 字段驱动）
# ─────────────────────────────────────────────────────────────────────────────
RC_TEMPLATE = """// avshield 自动生成资源脚本（版本信息伪装，M4 windres）
1 VERSIONINFO
FILEVERSION 1,0,0,0
PRODUCTVERSION 1,0,0,0
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName",      "{company}"
      VALUE "FileDescription",   "{description}"
      VALUE "FileVersion",      "{version}"
      VALUE "InternalName",     "{internal}"
      VALUE "LegalCopyright",   "(c) {company}"
      VALUE "OriginalFilename", "{internal}.exe"
      VALUE "ProductName",      "{product}"
      VALUE "ProductVersion",   "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x0409, 1200
  END
END
{icon_line}
"""
