"""Zero-dependency Python SDK for SentinelGate AI Agent Action Firewall."""

import functools
import json
import urllib.error
import urllib.request
from typing import Any, Callable


class SentinelBlockedError(PermissionError):
    """Raised when SentinelGate blocks a tool call."""


class SentinelPendingError(RuntimeError):
    """Raised or returned when SentinelGate holds an action for human approval."""


class SentinelGateClient:
    """HTTP client for any Python AI agent to route tool calls through SentinelGate."""

    def __init__(self, proxy_url: str = "http://localhost:8000", agent_id: str = "python-agent", framework: str = "custom"):
        self.proxy_url = proxy_url.rstrip("/")
        self.agent_id = agent_id
        self.framework = framework

    def execute(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        amount: float = 0.0,
        target_url: str | None = "local://sdk",
    ) -> dict[str, Any]:
        payload = {
            "agent_id": self.agent_id,
            "framework": self.framework,
            "tool_name": tool_name,
            "arguments": arguments or {},
            "target_url": target_url,
            "amount": float(amount),
        }
        req = urllib.request.Request(
            f"{self.proxy_url}/v1/proxy/execute",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw)
            except Exception:
                body = {"message": raw}
            if err.code in (403, 429):
                raise SentinelBlockedError(body.get("reason") or body.get("message") or "Blocked by SentinelGate")
            raise RuntimeError(f"SentinelGate HTTP {err.code}: {body}") from err


def sentinel_guard(
    proxy_url: str = "http://localhost:8000",
    agent_id: str = "python-agent",
    framework: str = "python-sdk",
    target_url: str | None = "local://sdk",
    amount_arg: str = "amount",
) -> Callable:
    """Decorator that routes any Python AI agent tool function through SentinelGate before execution."""
    client = SentinelGateClient(proxy_url=proxy_url, agent_id=agent_id, framework=framework)

    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            arguments: dict[str, Any] = dict(kwargs)
            if args:
                arguments["args"] = list(args)
            amount = float(kwargs.get(amount_arg, 0.0) or 0.0)

            verdict = client.execute(
                tool_name=func.__name__,
                arguments=arguments,
                amount=amount,
                target_url=target_url,
            )
            status = verdict.get("status")
            if status in ("PENDING", "pending"):
                return {
                    "status": "PENDING",
                    "action_id": verdict.get("id"),
                    "message": verdict.get("message", "Held for human approval in SentinelGate"),
                }
            if status == "REDACTED_AND_ALLOWED" and "sanitized_arguments" in verdict:
                return func(**verdict["sanitized_arguments"])
            return func(*args, **kwargs)

        return wrapper

    return decorator
