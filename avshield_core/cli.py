"""avshield CLI — Phase 1 MVP：输入 exe → AI 自动免杀 → 0 检出闭环。

默认流程:
  [M1] PE 体检 → [M7] AI 两路连通探测（统一 Anthropic Messages 客户端）
  → [M2] donut exe→shellcode（密钥随机 → 多态）
  → [M3→M4→M5 闭环] 策略(基线探测暴露面→AI 按检出反馈升级) → 确定性加密内嵌
     → AI 生成 main.c（编译错误回喂自修复，再失败降级确定性模板）→ mingw 编译
     （可选 windres 资源伪装）→ ClamAV 全量 + yara 回归规则 + PE 自检
     → 通过即收敛出产物，未通过检出反馈进下一轮（预算内）
  → report.json + ai_iterations.jsonl 审计留痕
  → [M6H] host 侧可用性断言（免杀收敛后自动执行）：在 Wine 载体对产物做行为断言
     （A 系 = 写标记文件 + 退出码 42；B 系 = 回连本地 listener + 四条指令往返逐条一致），
     PASS/FAIL 计入最终判定（退出码 0=全过 / 1=未收敛 / 2=前置错误 / 3=收敛但断言失败）
  → [M9] 动态检测规避与回归：策略注入反调试/反沙箱守卫（升级阶梯），Wine 宿主侧
     双运行差分实证（干净跑有行为 vs winedbg 跑零行为面），行为面摘要入报告
  → [M8] VMProtect 加壳：tools/vmprotect demo CLI（macOS universal 原生）对收敛产物
     pack/virtualization 加壳（.vmp 项目文件），VMP 产物过 ClamAV/yara 复扫后交付
     （壳运行时需真 Windows，宿主热运行不可验证——报告如实标注）
--phase0 保持 Phase 0 验证编排（探测/自检/降级链演练）。
仅限授权渗透测试场景使用。
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, config
from .utils import mask_key
from .m1_pe_inspect import inspect as pe_inspect, PEError
from .m2_donut import DonutConverter, DonutError
from .m3_ai_engine import AIEvasionEngine, TransformStrategy
from .m4_builder import PEBuilder
from .m5_detect import ClamAVScanner, YaraScanner, ScanError
from .m6_vmrun import VMUsabilityRunner
from .m7_ai_sched import AIRouter, AIRequest, AllRoutesFailed
from .evasion_pipeline import EvasionPipeline
from .m6_host_assert import run_availability_assertion, classify_kind_loose

_EICAR_HEAD = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
_EICAR_TAIL = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def hdr(title: str) -> None:
    print(f"\n{'─' * 66}\n{title}\n{'─' * 66}")


def kv(k: str, v) -> None:
    print(f"  {k:<32}{v}")


def _print_cfg(args) -> list:
    routes = config.resolve_routes()
    for i, r in enumerate(routes, 1):
        kv(f"AI 路{i} {r.name}", f"{r.base_url}  model={r.model}  key={mask_key(r.api_key)}  timeout={r.timeout_s}s")
    kv("donut", config.resolve_donut_src_dir() / "donut")
    kv("clamscan", f"{config.resolve_clamscan()}  (db: {config.resolve_clamdb()})")
    kv("yara", config.resolve_yara())
    kv("回归规则", config.RULES_DIR / "samples_regression.yar")
    return routes


def _probe_ai(args, out_dir: Path) -> tuple:
    """M7 两路探测 + 可选降级链演练。返回 (router, probes)。"""
    hdr("[M7] AI 调度层 — 两路连通性探测（统一 Anthropic Messages 客户端）")
    router = AIRouter.build()
    probes = router.probe_routes(AIRequest(messages=[{"role": "user", "content": "只回复两个字：调通"}]))
    for p in probes:
        status = "✓ OK" if p["ok"] else "✗ FAIL"
        print(f"  {status} [{p['route']}] model={p['model']} {p['latency_s']:.2f}s")
        if p["ok"]:
            kv("  · 应答", p["reply"][:60])
        else:
            kv("  · 失败原因", p["reason"][:160])
    print(f"  → 探测: {sum(1 for p in probes if p['ok'])}/{len(probes)} 在线")
    if args.demo_failover:
        print("\n  [演练] 降级链：主力路由强制 0.05s 超时 → “超时→重试≤2→切下一路”")
        fo_router = AIRouter.build(
            route_overrides={"primary": {"timeout_s": 0.05, "connect_timeout_s": 0.05}})
        try:
            reply, events = fo_router.ask(AIRequest(
                messages=[{"role": "user", "content": "只回复两个字：链路正常"}]))
            for e in events:
                mark = "✓" if e.ok else "✗"
                print(f"    {mark} {e.route} 第{e.attempt}次 {'成功' if e.ok else f'失败({e.reason}: {e.detail[:60]})'} {e.latency_s:.2f}s")
            print(f"    → 最终由 [{reply.route}]({reply.model}) 应答: {reply.brief(40)}")
        except AllRoutesFailed as e:
            print(f"    ✗ {e}")
    return router, probes


def _selftest_scan(out_dir: Path) -> int:
    """检测引擎 sanity：EICAR 必须 ClamAV 检出 + yara sanity 命中。"""
    eicar = out_dir / "eicar_test.txt"
    eicar.write_text(_EICAR_HEAD + _EICAR_TAIL)
    clam = ClamAVScanner()
    yr = YaraScanner()
    ok = True
    try:
        rep = clam.scan([eicar])
        hit = rep.infected[0][1] if rep.infected else None
        print(f"  [clam sanity] EICAR → {'✓ 检出 ' + hit if hit else '✗ 未检出(检测引擎异常)'}")
        ok = ok and bool(hit)
    except ScanError as e:
        print(f"  ✗ clamscan 异常: {e}"); ok = False
    rule = config.RULES_DIR / "eicar_sanity.yar"
    if rule.exists():
        try:
            m = yr.scan(eicar, rule)
            print(f"  [yara sanity] → {'✓ 命中 ' + ', '.join(x.rule for x in m) if m else '✗ 未命中'}")
            ok = ok and bool(m)
        except ScanError as e:
            print(f"  ✗ yara sanity: {e}"); ok = False
    return 0 if ok else 2


def _patch_report(out_dir: Path, report: dict) -> None:
    """把可用性断言结果并入 report.json（pipeline 主报告已写好，只追加 availability）。"""
    rp = out_dir / "report.json"
    try:
        data = json.loads(rp.read_text())
        data["availability"] = report.get("availability")
        rp.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str))
    except (OSError, json.JSONDecodeError) as e:
        print(f"  ⚠ report.json 可用性结果并入失败: {e}")


def _run_avail_stage(args, product: Path, input_path: Path, out_dir: Path):
    """[M6H] host 侧可用性断言 —— 免杀收敛后自动执行。返回 AssertResult 或 None(跳过)。"""
    hdr("[M6H] host 侧可用性断言 — 在免杀收敛(0 检出)之后自动执行")
    kind, basis = classify_kind_loose(input_path)
    if kind is None:
        print("  · 无法判定样例分型（回归规则未命中且文件名无特征）→ 断言跳过")
        return None
    kv("样例分型", f"{kind}  (依据: {basis})")
    res = run_availability_assertion(product, kind, out_dir)
    if res.error:
        print(f"  ✗ {res.error}")
        return res
    for c in res.checks:
        mark = "✓" if c["ok"] else "✗"
        print(f"  {mark} {c['name']}: {c['got']}")
    kv("可用性判定", f"{'PASS' if res.ok else 'FAIL'}  (明细: <out-dir>/avail_assert/{kind}/)")
    return res


def _run_assert_only(args, product: Path, out_dir: Path) -> int:
    """[M6H] 独立断言模式：只对指定产物跑 host 侧可用性断言（不做免杀闭环）。

    位置参数 input 仅用于样例分型（yara 样例身份串；--assert-type 可显式指定）。
    退出码：0=PASS  2=无法分型/前置错误  3=断言 FAIL。
    """
    hdr("[M6H] 独立可用性断言模式（不跑免杀闭环）")
    if not product.exists():
        print(f"  ✗ 产物不存在: {product}")
        return 2
    input_path = Path(args.input).expanduser().resolve()
    if args.assert_type != "auto":
        kind, basis = args.assert_type, "--assert-type 显式指定"
    else:
        kind, basis = classify_kind_loose(input_path)
        if kind is None:
            print("  ✗ 无法判定样例分型：请传 --assert-type a|b，或确认位置参数为原始样例（yara 身份串分型）")
            return 2
    kv("样例分型", f"{kind}  (依据: {basis})")
    res = run_availability_assertion(product, kind, out_dir)
    if res.error:
        print(f"  ✗ {res.error}")
    for c in res.checks:
        mark = "✓" if c["ok"] else "✗"
        print(f"  {mark} {c['name']}: {c['got']}")
    kv("可用性判定", f"{'PASS' if res.ok else 'FAIL'}  (明细: <out-dir>/avail_assert/{kind}/)")
    report_path = out_dir / "availability_report.json"
    try:
        report_path.write_text(json.dumps(res.as_dict(), ensure_ascii=False, indent=2, default=str),
                               encoding="utf-8")
    except OSError as e:
        print(f"  ⚠ 报告写入失败: {e}")
    kv("审计报告", report_path)
    return 0 if res.ok else 3


def _run_mvp(args, input_path: Path, out_dir: Path) -> int:
    """Phase 1 默认主流程。"""
    hdr("[CFG] AI 降级链与工具路径")
    _print_cfg(args)

    hdr("[M1] 输入分析 — PE 体检")
    try:
        rep = pe_inspect(input_path)
    except PEError as e:
        print(f"  ✗ {e}")
        return 2
    kv("架构/位宽", f"{rep['machine']} / {rep['bits']}bit / {rep['subsystem']}")
    kv("文件大小 / 熵", f"{rep['size']:,} B / {rep['whole_entropy']}")
    kv("M2 路线", rep["m2_route"])

    router = None
    probes = []
    rc = 0
    try:
        if not args.skip_ai:
            router, probes = _probe_ai(args, out_dir)
        else:
            print("[M7] --skip-ai：AI 探测与生成关闭，闭环走确定性策略阶梯+模板（降级模式）")

        if args.selftest:
            hdr("[M5] 检测引擎 sanity（EICAR 必须检出）")
            rc = max(rc, _selftest_scan(out_dir))

        hdr(f"[M2→M3→M4→M5] 免杀闭环迭代（预算 {args.max_rounds} 轮）")

        def on_event(rec: dict) -> None:
            stage = rec.get("stage", "")
            r = rec.get("round", 0)
            if stage == "strategy":
                st = rec.get("strategy", {})
                origin = rec.get("origin", "?")
                guards = "".join(
                    f" {k}=开" for k in ("anti_debug", "sandbox_avoid") if st.get(k))
                print(f"  · 轮{r} 策略[{origin}] encrypt={st.get('encrypt')} disguise={st.get('disguise')} "
                      f"api={st.get('api_resolve')} obf={st.get('string_obf')} junk={st.get('junk_code')} "
                      f"sleep={st.get('sleep_s')} resource={'是' if st.get('resource') else '否'}{guards}")
                if rec.get("rationale"):
                    print(f"      理由: {rec['rationale'][:100]}")
            elif stage == "payload":
                print(f"      载荷: {rec.get('size')}B 加密={rec.get('encrypt')} 形态={rec.get('disguise')}（CSPRNG 密钥+回环校验✓）")
            elif stage == "generate":
                origin = rec.get("origin", "ai")
                extra = f" 路由[{rec.get('route')}]({rec.get('model')}) {rec.get('latency_s')}s" if rec.get("route") else ""
                print(f"      loader 源码[{origin}]: {rec.get('source_len')} 行{extra}")
            elif stage == "repair":
                print(f"      编译自修复[{rec.get('route')}]({rec.get('model')}) {rec.get('latency_s')}s: 回喂 {rec.get('errors_fed')} 条错误 → {rec.get('source_len')} 行")
            elif stage == "compile_failed":
                print(f"      ✗ 编译失败(第{rec.get('attempt')}次): {rec.get('errors', [''])[0][:120] if rec.get('errors') else ''}")
            elif stage == "resource":
                print(f"      资源伪装: windres 注入（产品名 {rec.get('product')}）")
            elif stage == "resource_failed":
                print(f"      资源注入失败（忽略，裸编译继续）: {str(rec.get('error'))[:80]}")
            elif stage == "scan":
                det = rec.get("detections") or []
                pe_p = rec.get("pe_problems") or []
                det_s = "; ".join(f"{d['engine']}:{d['rule']}@{d['offset']}" for d in det) if det else "CLEAN"
                pe_s = f"  ⚠ PE自检: {'; '.join(pe_p)}" if pe_p else ""
                print(f"  · 轮{r} 检测: {det_s}{pe_s}")
                print(f"      产物 SHA256={rec.get('product_sha256')} 耗时{rec.get('took_s')}s")
            elif stage == "round_failed":
                print(f"  · 轮{r} 失败(编译)，反馈进入下一轮")
            elif stage == "converged":
                print(f"      → 收敛！产物 {rec.get('product')}")

        pipeline = EvasionPipeline(
            router, out_dir, arch=args.arch, max_rounds=args.max_rounds,
            ai_enabled=not args.skip_ai, on_event=on_event,
            vmp_mode=args.vmp, dynamic=not args.no_dynamic)
        t0 = time.time()
        try:
            result = pipeline.run(input_path)
        except (DonutError, PEError) as e:
            print(f"  ✗ {e}")
            return 2
        took = time.time() - t0

        if not args.legacy_probe:
            kv("传统远端状态探测", "默认跳过（如需显式启用传 --legacy-probe；相关远端操作当前属平台禁区）")
        else:
            hdr("[M6] 可用性测试闭环 — 状态探测（VM 内运行断言属后续 Phase，本流程不操作 VM）")
            vmr = VMUsabilityRunner()
            try:
                st = vmr.is_running()
                running = "Windows 11 64-bit Arm.vmx" in st.stdout
                print(f"  · vmrun 可用，VM 运行中: {'是' if running else '否'}（vmx: {Path(vmr.vmx).name}）")
            except Exception as e:
                print(f"  · vmrun 不可用: {str(e)[:120]}")

        hdr("[DONE] Phase 1 免杀闭环结果")
        ev = result.report["evasion"]
        kv("轮次", f"{ev['rounds_used']}/{ev['max_rounds']}  收敛: {'是' if ev['converged'] else '否'}")
        kv("总耗时", f"{took:.0f}s")
        for r in ev["rounds"]:
            det = "; ".join(f"{d['engine']}:{d['rule']}" for d in r.get("detections") or []) or "CLEAN"
            kv(f"  轮{r['round']}",
               f"[{r['strategy_origin']}→{r['source_origin']}] {r['strategy'].get('encrypt')}/"
               f"{r['strategy'].get('disguise')} · 检出: {det}" +
               (f" · PE: {'; '.join(r['pe_problems'])}" if r.get("pe_problems") else ""))
        if result.converged:
            prod = Path(result.product_path)
            kv("免杀产物", prod)
            kv("SHA256", result.product_sha256)
            kv("判定", result.report["product"]["final_verdict"])
            dyn = result.report.get("dynamic")
            if dyn:
                t = ", ".join(dyn.get("techniques") or []) or "无"
                ds = dyn.get("debug_suppression") or {}
                kv("M9 动态规避", f"技术: {t}  调试抑制: {ds.get('observed', ds.get('status', '?'))}")
            vp = result.report.get("vmprotect")
            if vp:
                if vp.get("status") == "packed":
                    kv("M8 VMProtect", f"{vp.get('mode')} → {vp.get('output')} "
                                       f"(复扫 {'CLEAN' if not (vp.get('engine_scan') or {}).get('detections') else '检出'})")
                else:
                    kv("M8 VMProtect", f"跳过/未打包: {vp.get('reason', vp.get('status'))}")
            if not args.skip_avail:
                avail = _run_avail_stage(args, Path(result.product_path), input_path, out_dir)
                result.report["availability"] = (avail.as_dict() if avail is not None
                                                 else {"skipped": "无法分型"})
                _patch_report(out_dir, result.report)
                if avail is not None and not avail.ok:
                    rc = max(rc, 3)
            else:
                kv("可用性断言", "--skip-avail 跳过")
                result.report["availability"] = {"skipped": "--skip-avail"}
                _patch_report(out_dir, result.report)
            kv("建议下一步", "可用性断言已自动执行（M6H）；后续远端部署断言属后续 Phase")
        else:
            print("  ✗ 预算内未收敛 —— 检查 ai_iterations.jsonl 与 build/ 各轮产物")
            rc = max(rc, 1)
        kv("审计报告", out_dir / "report.json")
        kv("AI 迭代日志", out_dir / "ai_iterations.jsonl")
        return rc
    finally:
        pass


def _run_phase0(args, input_path: Path, out_dir: Path) -> int:
    """Phase 0 验证编排（保留：探测/donut/扫描自检 + 降级链演练）。"""
    hdr("[CFG] AI 降级链与工具路径")
    _print_cfg(args)
    hdr("[M1] 输入分析 — PE 体检")
    try:
        rep = pe_inspect(input_path)
    except PEError as e:
        print(f"  ✗ {e}")
        return 2
    kv("架构/位宽", f"{rep['machine']} / {rep['bits']}bit / {rep['subsystem']}")
    kv("M2 路线", rep["m2_route"])
    report: dict = {"avshield_version": __version__, "phase": 0,
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                    "input": str(input_path), "steps": {}}
    report["steps"]["m1"] = rep
    router = None
    rc = 0
    try:
        if not args.skip_ai:
            router, probes = _probe_ai(args, out_dir)
            report["steps"]["m7_probe"] = probes
        hdr(f"[M2] donut exe→shellcode (arch={args.arch})")
        donut_res = None
        if not args.skip_donut:
            try:
                conv = DonutConverter()
                donut_res = conv.convert(input_path, arch=args.arch,
                                         out_path=out_dir / f"{input_path.stem}.donut_{args.arch}.bin")
            except DonutError as e:
                print(f"  ✗ {e}"); rc = max(rc, 1)
            else:
                report["steps"]["m2"] = vars(donut_res)
                kv("产物", donut_res.output_path)
                kv("大小/SHA256", f"{donut_res.size:,} B / {donut_res.sha256}")
        hdr("[M5] 检测引擎 sanity")
        if args.selftest:
            rc = max(rc, _selftest_scan(out_dir))
        else:
            print("  （--selftest 启用 EICAR sanity）")
        report_path = out_dir / "report_phase0.json"
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str))
        hdr("[DONE] Phase 0 验证完成")
        kv("审计报告", report_path)
        return rc
    finally:
        pass


def run(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="avshield",
        description="AI 自动免杀与可用性测试系统 (Phase 1 MVP) — 仅限授权渗透测试场景")
    ap.add_argument("input", help="输入 exe/dll（Windows PE）")
    ap.add_argument("--out-dir", default="./avshield_out", help="产物输出目录 (默认 ./avshield_out)")
    ap.add_argument("--arch", choices=["x86", "amd64", "both"], default="amd64",
                    help="donut 目标架构 (默认 amd64)")
    ap.add_argument("--max-rounds", type=int, default=5, help="免杀闭环轮次预算 (默认 5)")
    ap.add_argument("--skip-ai", action="store_true", help="关闭 AI（探测+生成），闭环走确定性降级")
    ap.add_argument("--selftest", action="store_true", help="检测引擎 sanity（EICAR 检出校验）")
    ap.add_argument("--demo-failover", action="store_true", help="降级链演练：主力 0.05s 超时→切下一路")
    ap.add_argument("--phase0", action="store_true", help="运行 Phase 0 验证编排（不做免杀闭环）")
    ap.add_argument("--skip-avail", action="store_true",
                    help="跳过 host 侧可用性断言（默认免杀收敛后自动执行）")
    ap.add_argument("--legacy-probe", action="store_true",
                    help="启用传统远端状态探测阶段（默认跳过）")
    ap.add_argument("--assert-product", metavar="EXE",
                    help="独立可用性断言模式：只对指定免杀产物跑 host 侧行为断言（位置参数为原始样例用于分型）")
    ap.add_argument("--assert-type", choices=["auto", "a", "b"], default="auto",
                    help="独立断言模式样例分型（默认 auto=yara 身份串、退回文件名特征）")
    ap.add_argument("--vmp", choices=["full", "pack", "off"], default="full",
                    help="VMProtect 加壳模式（默认 full=SDK 标记 Virtualization+Packing；"
                         "pack=纯打包；off=跳过。收敛后自动执行，VMP 产物复扫后交付）")
    ap.add_argument("--no-dynamic", action="store_true",
                    help="关闭 M9 动态检测规避与回归（默认开启：反调试/反沙箱守卫+wine 差分实证）")
    args = ap.parse_args(argv)

    out_dir = Path(args.out_dir).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    input_path = Path(args.input).expanduser().resolve()

    print(f"avshield {__version__} — AI 自动免杀与可用性测试系统"
          + ("（Phase 0 验证编排）" if args.phase0 else "（Phase 1 MVP 闭环）"))
    print(f"  输入: {input_path}")
    print(f"  输出: {out_dir}")
    if args.assert_product:
        return _run_assert_only(args, Path(args.assert_product).expanduser().resolve(), out_dir)
    if args.phase0:
        return _run_phase0(args, input_path, out_dir)
    return _run_mvp(args, input_path, out_dir)


def main() -> int:
    try:
        return run(sys.argv[1:])
    except KeyboardInterrupt:
        print("\n[中断]")
        return 130


if __name__ == "__main__":
    sys.exit(main())
