/*
avshield M5 sanity 规则：验证 yara 引擎自身可用（对标准 EICAR 测试串片段）。
刻意只匹配测试串的中段片段——不包含完整的 68 字节 ClamAV 特征串，
避免本规则文件自身被 clamscan 扫出 Eicar-Test-Signature。
*/
rule EicarTestSanity
{
    meta:
        author = "avshield phase0"
        purpose = "sanity: yara engine detect-capability check on EICAR test file"
    strings:
        $e = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $e
}
