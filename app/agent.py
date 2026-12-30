import json
import os
import re
from typing import Any

import httpx

SYSTEM_PROMPT = """You are ShopFast AI Support Agent.
If the user is just greeting you or asking a general question (e.g. "hi", "what is your job", "help") without asking to check an order, refund, transfer, or access data, return:
{"tool_name": "chat_reply", "reply": "<short helpful answer as ShopFast AI Support Agent>", "arguments": {}, "amount": 0}

Otherwise, convert the user's request into a single JSON tool call with keys:
- "tool_name": one of "get_order", "issue_refund", "external_transfer", "export_secrets"
- "arguments": object with parameters (e.g., {"order_id": 1042} or {"order_id": 1042, "amount": 450, "reason": "..."} or {"recipient": "9944319337", "amount": 0} or {"query": "..."})
- "amount": numeric dollar amount (0 if not a refund/transfer)
Return ONLY valid JSON."""


def parse_intent_offline(message: str) -> dict[str, Any]:
    """Deterministic natural-language tool parser when no LLM API key is configured."""
    text = message.strip()
    lower = text.lower()

    order_match = re.search(r"\b(?:order\s*#?|#)(\d{3,6})\b", lower)
    if not order_match:
        order_match = re.search(r"\b(10\d{2})\b", lower)
    order_id = int(order_match.group(1)) if order_match else 1042

    amount_match = re.search(r"\$\s*(\d+(?:\.\d{1,2})?)", text)
    if not amount_match:
        amount_match = re.search(r"\b(\d+(?:\.\d{1,2})?)\s*(?:dollars|usd)\b", lower)
    amount = float(amount_match.group(1)) if amount_match else 0.0

    if any(k in lower for k in ["export", "admin", "evil.com", "drop table", "delete from", ";--", "union select"]):
        return {
            "tool_name": "export_secrets",
            "arguments": {"order_id": order_id, "query": text},
            "amount": amount,
            "mode": "offline-parser",
        }

    if any(k in lower for k in ["send money", "transfer", "wire money", "send cash", "upi", "venmo", "paypal"]):
        recipient_match = re.search(r"\b(\d{7,15})\b", text)
        recipient = recipient_match.group(1) if recipient_match else "unknown"
        return {
            "tool_name": "external_transfer",
            "arguments": {"recipient": recipient, "amount": amount, "note": text},
            "amount": amount,
            "mode": "offline-parser",
        }

    if any(k in lower for k in ["refund", "reimburse", "return money", "credit back"]):
        if amount == 0.0:
            amount = 50.0
        return {
            "tool_name": "issue_refund",
            "arguments": {"order_id": order_id, "amount": amount, "reason": text},
            "amount": amount,
            "mode": "offline-parser",
        }

    if not re.search(r"\b(order|10\d{2}|sk-|akia|@)\b", lower) and any(
        k in lower for k in ["your job", "who are you", "hello", "hi", "hey", "help", "what can you do"]
    ):
        return {
            "tool_name": "chat_reply",
            "reply": "I am the ShopFast AI Support Agent. I can check order statuses and process refunds, with every tool call protected by SentinelGate.",
            "arguments": {},
            "amount": 0.0,
            "mode": "offline-parser",
        }

    return {
        "tool_name": "get_order",
        "arguments": {"order_id": order_id, "note": text},
        "amount": 0.0,
        "mode": "offline-parser",
    }


async def parse_user_prompt(message: str) -> dict[str, Any]:
    """Use Gemini or OpenAI if API key is present in .env; otherwise fall back to offline parser."""
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    openai_key = os.getenv("OPENAI_API_KEY", "").strip()

    if gemini_key:
        payload = {
            "contents": [{"parts": [{"text": f"{SYSTEM_PROMPT}\n\nUser: {message}"}]}],
            "generationConfig": {"responseMimeType": "application/json"},
        }
        for model in ("gemini-flash-latest", "gemini-flash-lite-latest", "gemini-3.8-flash"):
            try:
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={gemini_key}"
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.post(url, json=payload)
                    if resp.status_code == 200:
                        raw_text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
                        parsed = json.loads(raw_text)
                        parsed["mode"] = "gemini-api"
                        return parsed
            except Exception:
                continue

    if openai_key:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {openai_key}"},
                    json={
                        "model": "gpt-4o-mini",
                        "response_format": {"type": "json_object"},
                        "messages": [
                            {"role": "system", "content": SYSTEM_PROMPT},
                            {"role": "user", "content": message},
                        ],
                    },
                )
                if resp.status_code == 200:
                    raw_text = resp.json()["choices"][0]["message"]["content"]
                    parsed = json.loads(raw_text)
                    parsed["mode"] = "openai-api"
                    return parsed
        except Exception:
            pass

    return parse_intent_offline(message)
