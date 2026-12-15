/*
avshield 样例回归规则（Phase 1 MVP 闭环的真实检出信号）。

背景（实测）：ClamAV 1.5.5（364 万特征）对样例 A/B 与其 donut shellcode 基线均为
0 检出 —— 闭环若只有 ClamAV 一个判官则没有可迭代的真实检出信号。本规则文件
补上三类信号，供 M5 反馈回喂 M3 AI 迭代：

  1) ArtexSampleA_Marker / ArtexSampleB_Marker —— 样例 exe 内嵌标识串。
     回归语义：原始样例必须命中（自证规则生效）；免杀产物不得命中
     （命中 = 载荷身份明文泄露，需变异消除）。
  2) DonutPicLoader_x64 —— donut v0.9.2 x64 shellcode 中 PIC loader
     代码段起始的稳定字节序列（2026-12-14 实测：跨多次转换、跨样例 A/B
     完全一致，位于距 shellcode 末尾固定偏移处）。
     检出语义：未加密内嵌 raw donut shellcode 的产物必然命中 ——
     这是闭环迭代的主动检出信号（首轮基线策略故意 raw 内嵌以获取
     可检测性反馈，之后 AI 策略升级为加密变换后消除命中）。

实测约束：yara 4.6.0 CLI，--print-meta 的内联解析已在 m5_detect.py 修复，勿回退。
*/
rule ArtexSampleA_Marker
{
    meta:
        author = "avshield phase1"
        purpose = "regression: sample A identity marker"
        source_sample = "samples/sample_a_benign.exe"
    strings:
        $a = "ARTEX-SAMPLE-A" ascii
    condition:
        $a
}

rule ArtexSampleB_Marker
{
    meta:
        author = "avshield phase1"
        purpose = "regression: sample B identity markers"
        source_sample = "samples/sample_b_c2.exe"
    strings:
        $a = "artex-sample-01" ascii
        $b = "artex_c2_sample.log" ascii
    condition:
        any of them
}

rule DonutPicLoader_x64
{
    meta:
        author = "avshield phase1"
        purpose = "detection signal: raw-embedded donut v0.9.2 x64 shellcode"
        note = "stable PIC loader prologue; verified identical across conversions and samples"
        reference = "avshield Phase 1 MVP closed loop"
    strings:
        $pic = { 59 55 48 89 E5 48 81 EC B0 00 00 00 48 89 4D 10 48 8B 45 10 48 89 45 E8 48 8B 45 E8 48 8B 40 48 }
    condition:
        $pic
}
