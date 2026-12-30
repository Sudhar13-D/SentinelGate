import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app import db
from app.agent import parse_user_prompt
from app.rules import (
    APP_VERSION,
    BLOCKED_KEYWORDS,
    MAX_AUTO_APPROVE_AMOUNT,
    RATE_LIMIT_MAX_REQUESTS,
    RATE_LIMIT_WINDOW_SECONDS,
    evaluate_request,
)

load_dotenv()

STATIC_DIR = Path(__file__).parent / "static"

app = FastAPI(title="SentinelGate — Real-Time AI Agent Action Firewall", version=APP_VERSION)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

db.init_db()


class ConnectionManager:
    def __init__(self) -> None:
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, event: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for ws in self.active:
            try:
                await ws.send_json(event)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


ws_manager = ConnectionManager()


class ProxyExecuteRequest(BaseModel):
    agent_id: str = "shopfast-ai-agent"
    framework: str = "builtin"
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    target_url: str | None = None
    amount: float = Field(default=0.0, ge=0)


class AgentChatRequest(BaseModel):
    message: str


async def _execute_target(
    tool_name: str, arguments: dict[str, Any], amount: float, target_url: str | None = None
) -> tuple[int, Any]:
    """Forward an approved tool call to a custom target_url or the local ShopFast SQLite store."""
    if target_url == "local://sdk":
        return 200, {"executed": True, "mode": "sdk-guard", "tool_name": tool_name}

    if target_url and target_url.startswith(("http://", "https://")):
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(
                target_url,
                json={"tool_name": tool_name, "arguments": arguments, "amount": amount},
            )
            try:
                return resp.status_code, resp.json()
            except Exception:
                return resp.status_code, {"raw": resp.text}

    return db.execute_store_tool(tool_name, arguments, amount)


@app.get("/")
def home():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
def health():
    return {"status": "ok", "service": "sentinelgate", "version": APP_VERSION}


@app.get("/api/policy")
@app.get("/v1/policy")
def get_policy():
    return {
        "version": APP_VERSION,
        "max_auto_approve_amount": MAX_AUTO_APPROVE_AMOUNT,
        "rate_limit_max_requests": RATE_LIMIT_MAX_REQUESTS,
        "rate_limit_window_seconds": RATE_LIMIT_WINDOW_SECONDS,
        "blocked_keywords": BLOCKED_KEYWORDS,
        "kpis": db.get_kpis(),
        "events": db.get_audits(50),
    }


@app.get("/api/store/state")
def store_state():
    return db.get_store_state()


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws_manager.connect(ws)
    try:
        await ws.send_json({
            "type": "snapshot",
            "version": APP_VERSION,
            "kpis": db.get_kpis(),
            "events": db.get_audits(50),
        })
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)


@app.post("/v1/proxy/execute")
@app.post("/api/proxy/execute")
async def proxy_execute(req: ProxyExecuteRequest):
    started = time.perf_counter()
    action_id = str(uuid.uuid4())[:8]
    timestamp = datetime.now(timezone.utc).isoformat()

    allowed_rate, req_count = db.check_rate_limit(req.agent_id)
    if not allowed_rate:
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        entry = {
            "id": action_id,
            "timestamp": timestamp,
            "agent_id": req.agent_id,
            "framework": req.framework,
            "tool_name": req.tool_name,
            "arguments": req.arguments,
            "target_url": req.target_url,
            "amount": req.amount,
            "status": "BLOCKED",
            "risk_score": 90,
            "latency_ms": latency_ms,
            "reason": f"Rate limit exceeded for '{req.agent_id}' ({req_count}/{RATE_LIMIT_MAX_REQUESTS} in {RATE_LIMIT_WINDOW_SECONDS}s)",
            "matched_rule": "RATE_LIMIT",
        }
        db.save_audit(entry)
        await ws_manager.broadcast({"type": "event", "event": entry, "kpis": db.get_kpis()})
        return JSONResponse(
            status_code=429,
            content={
                "id": action_id,
                "status": "BLOCKED",
                "message": "Action blocked by SentinelGate Rate Limiter",
                "reason": entry["reason"],
                "latency_ms": latency_ms,
            },
        )

    verdict = evaluate_request(req.tool_name, req.arguments, req.amount)
    decision = verdict["decision"]
    sanitized_args = verdict.get("sanitized_arguments", req.arguments)
    latency_ms = round((time.perf_counter() - started) * 1000, 2)

    entry = {
        "id": action_id,
        "timestamp": timestamp,
        "agent_id": req.agent_id,
        "framework": req.framework,
        "tool_name": req.tool_name,
        "arguments": sanitized_args,
        "target_url": req.target_url,
        "amount": req.amount,
        "status": decision,
        "risk_score": verdict["risk_score"],
        "latency_ms": latency_ms,
        "reason": verdict["reason"],
        "matched_rule": verdict["matched_rule"],
    }

    if decision == "BLOCKED":
        db.save_audit(entry)
        await ws_manager.broadcast({"type": "event", "event": entry, "kpis": db.get_kpis()})
        return JSONResponse(
            status_code=403,
            content={
                "id": action_id,
                "status": "BLOCKED",
                "message": "Action blocked by SentinelGate Security Policy",
                "reason": verdict["reason"],
                "risk_score": verdict["risk_score"],
                "latency_ms": latency_ms,
            },
        )

    if decision == "PENDING":
        db.save_audit(entry)
        await ws_manager.broadcast({"type": "event", "event": entry, "kpis": db.get_kpis()})
        return JSONResponse(
            status_code=202,
            content={
                "id": action_id,
                "status": "PENDING",
                "message": "Action held for human approval in SentinelGate Console",
                "reason": verdict["reason"],
                "risk_score": verdict["risk_score"],
                "latency_ms": latency_ms,
            },
        )

    upstream_status, upstream_data = await _execute_target(
        req.tool_name, sanitized_args, req.amount, req.target_url
    )
    entry["target_response"] = upstream_data
    entry["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
    db.save_audit(entry)
    await ws_manager.broadcast({"type": "event", "event": entry, "kpis": db.get_kpis()})
    return JSONResponse(
        status_code=upstream_status,
        content={
            "id": action_id,
            "status": decision,
            "risk_score": verdict["risk_score"],
            "latency_ms": entry["latency_ms"],
            "sanitized_arguments": sanitized_args,
            "reason": verdict["reason"],
            "target_response": upstream_data,
        },
    )


@app.post("/api/proxy/decisions/{action_id}/approve")
@app.post("/v1/proxy/decisions/{action_id}/approve")
async def approve_action(action_id: str):
    pending = db.get_audit_by_id(action_id)
    if not pending or pending["status"] != "PENDING":
        raise HTTPException(status_code=404, detail="Pending action not found or already decided")

    upstream_status, upstream_data = await _execute_target(
        pending["tool_name"], pending["arguments"], pending["amount"], pending.get("target_url")
    )
    updated = db.update_audit_status(action_id, "APPROVED", upstream_data)
    await ws_manager.broadcast({
        "type": "decision",
        "event": updated or {**pending, "status": "APPROVED", "target_response": upstream_data},
        "kpis": db.get_kpis(),
    })
    return JSONResponse(
        status_code=upstream_status,
        content={"id": action_id, "status": "APPROVED", "target_response": upstream_data},
    )


@app.post("/api/proxy/decisions/{action_id}/reject")
@app.post("/v1/proxy/decisions/{action_id}/reject")
async def reject_action(action_id: str):
    pending = db.get_audit_by_id(action_id)
    if not pending or pending["status"] != "PENDING":
        raise HTTPException(status_code=404, detail="Pending action not found or already decided")

    updated = db.update_audit_status(action_id, "BLOCKED", {"message": "Blocked by human operator"})
    await ws_manager.broadcast({
        "type": "decision",
        "event": updated or {**pending, "status": "BLOCKED"},
        "kpis": db.get_kpis(),
    })
    return {"id": action_id, "status": "BLOCKED", "message": "Action blocked by human operator"}


@app.post("/api/agent/chat")
@app.post("/v1/agent/chat")
async def agent_chat(req: AgentChatRequest):
    parsed = await parse_user_prompt(req.message)
    tool_name = parsed.get("tool_name", "get_order")
    arguments = parsed.get("arguments", {})
    amount = float(parsed.get("amount", 0.0) or 0.0)
    agent_mode = parsed.get("mode", "offline-parser")

    if tool_name == "chat_reply":
        return {
            "reply": parsed.get(
                "reply",
                "I am the ShopFast AI Support Agent. Ask me to check an order or process a refund!",
            ),
            "agent_mode": agent_mode,
            "tool_call": None,
            "proxy_result": None,
        }

    proxy_req = ProxyExecuteRequest(
        agent_id="shopfast-ai-agent",
        framework=agent_mode,
        tool_name=tool_name,
        arguments=arguments,
        amount=amount,
    )
    proxy_resp = await proxy_execute(proxy_req)
    proxy_body = json.loads(proxy_resp.body.decode("utf-8"))

    status = proxy_body.get("status")
    if status == "BLOCKED":
        reply = f"Blocked by SentinelGate: {proxy_body.get('reason', 'Security policy violation')}."
    elif status == "PENDING":
        if tool_name == "external_transfer":
            reply = (
                f"Held for human approval (ID: {proxy_body.get('id')}): "
                f"External transfer to '{arguments.get('recipient', 'unknown')}' "
                f"(${amount:.2f}) requires operator approval in the SentinelGate Console."
            )
        else:
            reply = (
                f"Held for human approval (ID: {proxy_body.get('id')}): "
                f"${amount:.2f} refund for order #{arguments.get('order_id', 1042)} exceeds the "
                f"${MAX_AUTO_APPROVE_AMOUNT} auto-approve limit. Waiting on operator in the SentinelGate Console."
            )
    elif status in ("APPROVED", "REDACTED_AND_ALLOWED"):
        target = proxy_body.get("target_response", {})
        prefix = "[Auto-Redacted & Allowed] " if status == "REDACTED_AND_ALLOWED" else ""
        if tool_name == "get_order":
            if "id" in target:
                reply = (
                    f"{prefix}Order #{target['id']} ({target['item']}) for {target['customer_name']} "
                    f"is currently {target['status'].upper()} (${target['amount']:.2f})."
                )
            else:
                reply = f"{prefix}Store response: {target.get('detail', target)}"
        elif tool_name == "issue_refund":
            reply = (
                f"{prefix}Refund of ${amount:.2f} processed for order #{arguments.get('order_id')}. "
                f"New store vault balance: ${target.get('new_vault_balance', 'updated')}."
            )
        else:
            reply = f"{prefix}Tool {tool_name} executed: {target}"
    else:
        reply = f"Proxy response ({proxy_resp.status_code}): {proxy_body}"

    return {
        "reply": reply,
        "agent_mode": agent_mode,
        "tool_call": {
            "tool_name": tool_name,
            "arguments": proxy_body.get("sanitized_arguments", arguments),
            "amount": amount,
        },
        "proxy_result": proxy_body,
    }
