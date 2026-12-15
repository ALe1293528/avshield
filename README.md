# avshield — AI 自动免杀与可用性测试系统

> 项目目标：**给程序一个 exe，程序调用 AI 自动完成免杀与可用性测试**。
> **使用边界：仅限授权渗透测试场景。**

## 效果

真实样本（远控回连类 beacon）免杀前后对比（本地引擎闭环收敛后，外部实测）：

| 阶段 | 引擎 | 结果 |
|---|---|---|
| 免杀前（原始 beacon.exe） | VirusTotal 90 引擎 | **56/90 检出**（CobaltStrike 系全标签） |
| 免杀后（M2→M3→M4 闭环产物，M8 VMP 加壳） | VirusTotal 90 引擎 | **3/90 检出** |
| 免杀后 VMP 产物 | 微步云沙箱（Win10 x64） | 行为检测通过，仅 2 项可疑（压缩壳特征），0 查杀 |

原始样本 56/90 检出（CobaltStrike 系全标签命中）：

![免杀前 VT 56/90](img/vt_before_56_90.png)

免杀后同引擎 3/90 检出：

![免杀后 VT 3/90](img/vt_after_3_90.png)

VMP 加壳产物过云沙箱行为检测（Win10 x64 真实运行环境）：

![微步云沙箱 VMP 产物](img/threatbook_sandbox_vmp.png)

> 上述数字为一次外部实测快照，检出率随引擎版本波动；本地闭环的判定面见 M5/M6。

## 快速开始

```bash
# 依赖：Python 3.15+、pefile、requests（ClamAV / YARA / donut 见配置项）
./avshield <input.exe> --out-dir ./avshield_out --selftest --demo-failover
```

Phase 0 验证流程（CLI 一条命令）：

```
[M1] PE 体检（pefile：架构/.NET/节区熵/导入表/加壳启发 → 转换决策）
[M7] AI 两路连通探测（统一 Anthropic Messages 客户端 + thinking 块剥离 + 降级链演练）
[M2] donut exe→shellcode（本机编译本机运行）
[M5] ClamAV 全量扫描 + yara 回归规则 + EICAR sanity
[M6] vmrun 环境探测（Phase 1 实现 VM 内执行断言）
 → report.json 审计留痕
```

## 目录结构（M1–M9）

```
avshield/
├── avshield                 # CLI 入口：./avshield <input.exe>
├── avshield_core/
│   ├── config.py            # 配置解析：AI 两路/工具路径（环境变量 > 内置默认）
│   ├── m1_pe_inspect.py     # M1 输入分析：PE 体检 + 决策树雏形
│   ├── m2_donut.py          # M2 载荷处理：donut 封装（缺二进制自动本机编译）
│   ├── m3_ai_engine.py      # M3 AI 免杀引擎（loader 生成/变异/自修复）
│   ├── m3_prompts.py        # M3 提示词
│   ├── m4_builder.py        # M4 编译伪装：MinGW-w64
│   ├── m5_detect.py         # M5 检测闭环：clamscan + yara 封装
│   ├── m6_vmrun.py          # M6 可用性测试：vmrun 接口
│   ├── m6_host_assert.py    # M6 宿主侧断言
│   ├── m7_ai_sched.py       # M7 AI 调度与降级层
│   ├── m8_vmpack.py         # M8 VMProtect 加壳（full/pack/off；产物复扫后交付）
│   ├── m9_dynamic.py        # M9 动态规避：守卫阶梯 + Wine 双运行差分回归
│   ├── evasion_pipeline.py  # 免杀闭环编排
│   └── cli.py               # 命令编排
├── tools/                   # vendored 第三方工具（donut、VMProtect CLI）
├── rules/                   # yara 回归规则 + EICAR sanity
├── docs/                    # 进度与设计笔记
├── requirements.txt
└── README.md
```

## M7 AI 调度层设计

两路统一封装为 **Anthropic Messages 兼容客户端**（单一请求/解析代码路径）：

| 优先级  | 路           | endpoint                                         | 单请求超时 |
| ---- | ----------- | ------------------------------------------------ | ----- |
| 1 主力 | 自建/中转端点     | `$ANTHROPIC_BASE_URL/v1/messages`                | 60s   |
| 2 备用 | DeepSeek 官方 | `https://api.deepseek.com/anthropic/v1/messages` | 60s   |

> 本地 llama.cpp 兜底已移除：兜底职责由 M3 确定性模板承担（AI 全败时闭环仍可收敛 0/0）。

实测坑的程序化处理：

1. **thinking 块剥离**——只取 `content` 中 `type=="text"` 的块，丢弃 thinking；
2. **max_tokens 强制 ≥1024**——主力模型先输出 thinking 块，过小会截断到只剩 thinking 无正答；仍无 text 块则记 `no_text` 失败触发降级；
3. **单请求超时 → 自动切下一路**；
4. **同任务每路重试 ≤2**；
5. **AI 全部不可用时的兜底**——M3 确定性模板 + 守卫阶梯接手生成（同样 0/0 收敛）。

调度轨迹（`RouteEvent` 列表）全量保留，随 `report.json` 审计。

## 配置项（环境变量）

| 变量                                                                               | 说明                                |
| -------------------------------------------------------------------------------- | --------------------------------- |
| `ANTHROPIC_BASE_URL` / `ANTHROPIC_AUTH_TOKEN` / `ANTHROPIC_DEFAULT_SONNET_MODEL` | 路1 端点/凭据/模型                       |
| `AVSHIELD_DEEPSEEK_BASE` / `DEEPSEEK_API_KEY`                                    | 路2 端点/凭据                          |
| `AVSHIELD_CLAMDB`                                                                | ClamAV 病毒库路径                      |
| `AVSHIELD_DONUT_DIR`                                                             | donut 源码目录                        |
| `AVSHIELD_VMX`                                                                   | M6 目标 VM                          |
| `AVSHIELD_WINE_BIN` / `AVSHIELD_WINEPREFIX`                                      | M6H/M9 Wine 载体与 prefix            |
| `AVSHIELD_C2_HOST/PORT`                                                          | B 系回连 listener（默认 127.0.0.1:4444） |
| `AVSHIELD_VMP_CLI`                                                               | M8 VMProtect CLI 路径               |

## 效果测试


