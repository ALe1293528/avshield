"""M7 — AI 调度与降级层（Phase 0 核心交付）。

两路接入统一封装为 Anthropic Messages 兼容客户端：
  路1 主力  Anthropic 兼容端点  (ANTHROPIC_BASE_URL / ANTHROPIC_AUTH_TOKEN 环境变量)
  路2 备用  DeepSeek 官方       (DEEPSEEK_API_KEY 环境变量)
  （原路3 本地 llama.cpp 兜底已按需求移除；兜底职责由 M3 确定性模板承担）

程序化处理的实测坑：
  ① thinking 块剥离：只取 content 中 type=="text" 的块，丢弃 thinking；
  ② max_tokens 强制 ≥1024（否则主力模型只输出 thinking 且被截断，无正答）；
  ③ 单请求超时（主力 60s）→ 自动切下一路；
  ④ 同一任务每路重试 ≤2 次；
"""
from __future__ import annotations

import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import requests

from . import config
from .config import AIRoute, MIN_MAX_TOKENS


class AISchedError(Exception):
    """AI 调度层基础异常。"""


class RouteAttemptError(AISchedError):
    """单路单次尝试失败（超时/HTTP错误/无 text 块）。携带原因供审计。"""

    def __init__(self, route: str, reason: str, detail: str = ""):
        self.route, self.reason, self.detail = route, reason, detail
        super().__init__(f"[{route}] {reason}: {detail}"[:500])


class AllRoutesFailed(AISchedError):
    """全链失败。events 为完整调度轨迹（供审计/回喂）。"""

    def __init__(self, message: str, events: list):
        self.events = events
        super().__init__(message)


@dataclass
class AIRequest:
    messages: list                     # [{"role": "user"|"assistant", "content": "..."}]
    system: Optional[str] = None
    max_tokens: int = MIN_MAX_TOKENS  # 低于 1024 会被钳制（实测坑②）
    temperature: Optional[float] = None
    model: Optional[str] = None       # 覆盖路由默认模型


@dataclass
class AIReply:
    route: str
    model: str
    text: str
    had_thinking: bool = False
    stop_reason: str = ""
    latency_s: float = 0.0
    usage: dict = field(default_factory=dict)

    def brief(self, n: int = 120) -> str:
        t = self.text.replace("\n", "⏎")
        return t[:n] + ("…" if len(t) > n else "")


@dataclass
class RouteEvent:
    """调度轨迹事件（审计用）。"""
    route: str
    attempt: int
    ok: bool
    reason: str = ""        # ok=False 时：timeout / http_error / no_text / spawn_error
    detail: str = ""
    latency_s: float = 0.0


class AnthropicClient:
    """统一 Anthropic Messages 兼容客户端（三路共用同一请求/解析代码路径）。

    - 请求: POST {base_url}/v1/messages, 头 x-api-key + anthropic-version
    - 解析: 只拼接 content 中 type=="text" 的块（thinking 块剥离，实测坑①）
    - 无 text 块 → RouteAttemptError（典型为 max_tokens 截断只余 thinking）
    """

    api_kind = "anthropic-messages"

    def __init__(self, route: AIRoute, session: Optional[requests.Session] = None):
        self.route = route
        self.session = session or requests.Session()

    def build_payload(self, req: AIRequest) -> dict:
        # 实测坑②：max_tokens 强制 ≥1024
        mt = max(int(req.max_tokens or 0), MIN_MAX_TOKENS)
        payload = {
            "model": req.model or self.route.model,
            "max_tokens": mt,
            "messages": req.messages,
        }
        if req.system:
            payload["system"] = req.system
        if req.temperature is not None:
            payload["temperature"] = req.temperature
        return payload

    def ask(self, req: AIRequest) -> AIReply:
        url = self.route.base_url.rstrip("/") + "/v1/messages"
        headers = {
            "content-type": "application/json",
            "x-api-key": self.route.api_key,
            "anthropic-version": "2023-06-01",
        }
        t0 = time.time()
        try:
            r = self.session.post(
                url, json=self.build_payload(req), headers=headers,
                timeout=(self.route.connect_timeout_s, self.route.timeout_s),
            )
        except requests.Timeout as e:
            raise RouteAttemptError(self.route.name, "timeout",
                                    f"connect/read > {self.route.connect_timeout_s}/{self.route.timeout_s}s: {e.__class__.__name__}")
        except requests.RequestException as e:
            raise RouteAttemptError(self.route.name, "conn_error", str(e)[:300])

        if r.status_code != 200:
            raise RouteAttemptError(self.route.name, "http_error",
                                    f"HTTP {r.status_code}: {r.text[:300]}")

        try:
            data = r.json()
        except ValueError:
            raise RouteAttemptError(self.route.name, "bad_json", r.text[:200])

        blocks = data.get("content") or []
        # 实测坑①：thinking 块剥离，只取 text
        texts = [b.get("text", "") for b in blocks
                 if isinstance(b, dict) and b.get("type") == "text"]
        had_thinking = any(isinstance(b, dict) and b.get("type") == "thinking" for b in blocks)
        stop_reason = data.get("stop_reason", "")
        text = "\n".join(t for t in texts if t).strip()

        if not text:
            raise RouteAttemptError(
                self.route.name, "no_text",
                f"无 text 块(thinking={'有' if had_thinking else '无'}, stop_reason={stop_reason}) — 疑似 max_tokens 截断，已按坑②钳制仍失败",
            )

        return AIReply(
            route=self.route.name,
            model=data.get("model", self.route.model),
            text=text,
            had_thinking=had_thinking,
            stop_reason=stop_reason,
            latency_s=time.time() - t0,
            usage=data.get("usage") or {},
        )


class AIRouter:
    """两路调度器：按优先级请求 → 单请求超时/失败 → 重试(≤2) → 降级切下一路。"""

    def __init__(self, routes: list[AIRoute], providers: dict[str, AnthropicClient]):
        self.routes = routes
        self.providers = providers

    @classmethod
    def build(cls, route_overrides: Optional[dict[str, dict]] = None) -> "AIRouter":
        """route_overrides: {route_name: {field: value}}，用于降级链演练等场景。"""
        routes = config.resolve_routes()
        providers: dict[str, AnthropicClient] = {}
        for r in routes:
            sess = requests.Session()
            sess.trust_env = True    # 云端路走环境代理(127.0.0.1:7890)，i4 实测路径
            providers[r.name] = AnthropicClient(r, session=sess)
        if route_overrides:
            for r in routes:
                ov = route_overrides.get(r.name)
                if ov:
                    for k, v in ov.items():
                        setattr(r, k, v)
        return cls(routes, providers)

    def ask(self, req: AIRequest,
            trace: Optional[list] = None) -> tuple[AIReply, list[RouteEvent]]:
        """沿降级链请求；返回 (成功应答, 完整调度轨迹)。全链失败抛 AllRoutesFailed(含轨迹)。"""
        events = trace if trace is not None else []
        for route in self.routes:
            client = self.providers[route.name]
            for attempt in range(1, route.max_attempts + 1):
                t0 = time.time()
                try:
                    reply = client.ask(req)
                    events.append(RouteEvent(route.name, attempt, True,
                                             latency_s=time.time() - t0))
                    return reply, events
                except RouteAttemptError as e:
                    events.append(RouteEvent(route.name, attempt, False,
                                             reason=e.reason, detail=e.detail,
                                             latency_s=time.time() - t0))
                except AISchedError as e:   # 兜底：provider 级异常也计入并降级
                    events.append(RouteEvent(route.name, attempt, False,
                                             reason="sched_error", detail=str(e)[:300],
                                             latency_s=time.time() - t0))
            # 该路 attempts 用尽 → 降级下一路
        raise AllRoutesFailed("三路全部失败: " + " | ".join(
            f"{e.route}#{e.attempt}:{e.reason}" for e in events if not e.ok), events)

    def probe_routes(self, req: AIRequest) -> list[dict]:
        """三路连通性探测：每路独立发一次（不降级、各路单次尝试），
        返回逐路状态字典（成功/失败+原因+延迟+thinking剥离情况）。"""
        out = []
        for route in self.routes:
            client = self.providers[route.name]
            entry = {"route": route.name, "model": route.model,
                     "endpoint": route.base_url, "ok": False, "reason": "",
                     "latency_s": 0.0, "reply": "", "had_thinking": False,
                     "stop_reason": ""}
            t0 = time.time()
            try:
                r = client.ask(req)
                entry.update(ok=True, latency_s=r.latency_s, reply=r.text,
                             had_thinking=r.had_thinking, stop_reason=r.stop_reason,
                             model=r.model)
            except RouteAttemptError as e:
                entry.update(reason=f"{e.reason}: {e.detail}",
                             latency_s=time.time() - t0)
            except AISchedError as e:
                entry.update(reason=f"sched_error: {str(e)[:200]}",
                             latency_s=time.time() - t0)
            out.append(entry)
        return out
