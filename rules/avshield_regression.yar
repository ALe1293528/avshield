/*
avshield M5 回归规则：载荷完整性回归测试。
用途：防止变异(M2/M3)破坏载荷完整性——
  · 原始 benign 样例 exe 中编译进的可读标记串 → 预期命中；
  · donut 转换产物（默认 chacha 加密）→ 预期不命中。
若对转换产物意外命中，说明加密层配置被后续变异破坏，应立即回归。
*/
rule AvshieldBenignMarker
{
    meta:
        author = "avshield phase0"
        purpose = "regression: marker visible in source exe, hidden in donut shellcode"
        reference = "avshield M5 regression"
    strings:
        $m1 = "AVSHIELD-BENIGN-2026" ascii
    condition:
        $m1
}
