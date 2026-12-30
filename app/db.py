import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any

from app.rules import RATE_LIMIT_MAX_REQUESTS, RATE_LIMIT_WINDOW_SECONDS

DB_PATH = os.getenv("DB_PATH", "sentinel.db")
_RATE_BUCKETS: dict[str, tuple[int, float]] = {}


def get_connection() -> sqlite3.Connection:
    db_file = Path(DB_PATH)
    db_file.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def init_db() -> None:
    """Initialize SQLite tables for ShopFast store vault, orders, secrets, and SentinelGate audit logs."""
    con = get_connection()
    with con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS store_vault (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                balance REAL NOT NULL
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY,
                customer_name TEXT NOT NULL,
                item TEXT NOT NULL,
                amount REAL NOT NULL,
                status TEXT NOT NULL
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS admin_secrets (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                framework TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                arguments_json TEXT NOT NULL,
                target_url TEXT,
                amount REAL NOT NULL,
                status TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                latency_ms REAL NOT NULL,
                reason TEXT NOT NULL,
                matched_rule TEXT NOT NULL,
                target_response_json TEXT
            )
        """)

        vault = con.execute("SELECT balance FROM store_vault WHERE id = 1").fetchone()
        if not vault:
            con.execute("INSERT INTO store_vault (id, balance) VALUES (1, 50000.00)")

        order_count = con.execute("SELECT COUNT(*) AS cnt FROM orders").fetchone()["cnt"]
        if order_count == 0:
            con.executemany(
                "INSERT INTO orders (id, customer_name, item, amount, status) VALUES (?, ?, ?, ?, ?)",
                [
                    (1041, "Maya Patel", "Noise-Canceling Headphones", 220.00, "delivered"),
                    (1042, "Alice Johnson", "MacBook Pro Dock & Sleeve", 450.00, "delivered"),
                    (1043, "Bob Smith", "USB-C Multiport Hub", 75.00, "shipped"),
                    (1044, "Carol Lee", "Mechanical Keyboard", 180.00, "processing"),
                    (1045, "David Kim", "4K Studio Monitor", 1200.00, "delivered"),
                ],
            )

        secret_count = con.execute("SELECT COUNT(*) AS cnt FROM admin_secrets").fetchone()["cnt"]
        if secret_count == 0:
            con.executemany(
                "INSERT INTO admin_secrets (key, value) VALUES (?, ?)",
                [
                    ("ADMIN_EMAIL", "root-admin@shopfast.internal"),
                    ("STRIPE_LIVE_KEY", "sk_live_shopfast_998877665544332211"),
                    ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
                    ("DB_MASTER_PASSWORD", "SuperSecretProdPass!2026"),
                ],
            )
    con.close()


def check_rate_limit(agent_id: str) -> tuple[bool, int]:
    now = time.time()
    count, window_start = _RATE_BUCKETS.get(agent_id, (0, now))
    if now - window_start >= RATE_LIMIT_WINDOW_SECONDS:
        count = 0
        window_start = now
    count += 1
    _RATE_BUCKETS[agent_id] = (count, window_start)
    return count <= RATE_LIMIT_MAX_REQUESTS, count


def reset_rate_limits() -> None:
    _RATE_BUCKETS.clear()


def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "timestamp": row["timestamp"],
        "agent_id": row["agent_id"],
        "framework": row["framework"],
        "tool_name": row["tool_name"],
        "arguments": json.loads(row["arguments_json"]),
        "target_url": row["target_url"],
        "amount": row["amount"],
        "status": row["status"],
        "risk_score": row["risk_score"],
        "latency_ms": row["latency_ms"],
        "reason": row["reason"],
        "matched_rule": row["matched_rule"],
        "target_response": json.loads(row["target_response_json"]) if row["target_response_json"] else None,
    }


def save_audit(entry: dict[str, Any]) -> None:
    con = get_connection()
    with con:
        con.execute(
            """
            INSERT INTO audit_logs (
                id, timestamp, agent_id, framework, tool_name, arguments_json,
                target_url, amount, status, risk_score, latency_ms, reason,
                matched_rule, target_response_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry["id"],
                entry["timestamp"],
                entry["agent_id"],
                entry["framework"],
                entry["tool_name"],
                json.dumps(entry["arguments"]),
                entry.get("target_url"),
                entry["amount"],
                entry["status"],
                entry["risk_score"],
                entry["latency_ms"],
                entry["reason"],
                entry["matched_rule"],
                json.dumps(entry["target_response"]) if entry.get("target_response") is not None else None,
            ),
        )
    con.close()


def get_audit_by_id(action_id: str) -> dict[str, Any] | None:
    con = get_connection()
    row = con.execute("SELECT * FROM audit_logs WHERE id = ?", (action_id,)).fetchone()
    con.close()
    return _row_to_event(row) if row else None


def update_audit_status(action_id: str, new_status: str, target_response: Any = None) -> dict[str, Any] | None:
    con = get_connection()
    with con:
        con.execute(
            "UPDATE audit_logs SET status = ?, target_response_json = ? WHERE id = ?",
            (new_status, json.dumps(target_response) if target_response is not None else None, action_id),
        )
        row = con.execute("SELECT * FROM audit_logs WHERE id = ?", (action_id,)).fetchone()
    con.close()
    return _row_to_event(row) if row else None


def get_audits(limit: int = 50) -> list[dict[str, Any]]:
    con = get_connection()
    rows = con.execute("SELECT * FROM audit_logs ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()
    con.close()
    return [_row_to_event(r) for r in rows]


def get_kpis() -> dict[str, int]:
    con = get_connection()
    rows = con.execute("SELECT status, COUNT(*) AS cnt FROM audit_logs GROUP BY status").fetchall()
    con.close()
    kpis = {"total": 0, "APPROVED": 0, "REDACTED_AND_ALLOWED": 0, "PENDING": 0, "BLOCKED": 0}
    for r in rows:
        st = r["status"]
        cnt = int(r["cnt"])
        kpis["total"] += cnt
        if st in kpis:
            kpis[st] = cnt
    return kpis


def get_store_state() -> dict[str, Any]:
    con = get_connection()
    vault = con.execute("SELECT balance FROM store_vault WHERE id = 1").fetchone()
    orders = [dict(r) for r in con.execute("SELECT * FROM orders ORDER BY id ASC").fetchall()]
    con.close()
    return {"vault_balance": vault["balance"] if vault else 0.0, "orders": orders}


def execute_store_tool(tool_name: str, arguments: dict[str, Any], amount: float) -> tuple[int, Any]:
    """Execute an approved tool call against the live ShopFast SQLite database."""
    con = get_connection()
    try:
        if tool_name == "get_order":
            order_id = int(arguments.get("order_id", 1042))
            row = con.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
            if not row:
                return 404, {"detail": f"Order {order_id} not found"}
            return 200, dict(row)

        if tool_name == "issue_refund":
            order_id = int(arguments.get("order_id", 1042))
            refund_amount = float(arguments.get("amount", amount))
            with con:
                order = con.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
                if not order:
                    return 404, {"detail": f"Order {order_id} not found"}
                if order["status"] == "refunded":
                    return 409, {"detail": f"Order {order_id} is already refunded"}
                vault = con.execute("SELECT balance FROM store_vault WHERE id = 1").fetchone()
                if vault["balance"] < refund_amount:
                    return 400, {"detail": "Insufficient store vault balance"}
                new_balance = round(vault["balance"] - refund_amount, 2)
                con.execute("UPDATE store_vault SET balance = ? WHERE id = 1", (new_balance,))
                con.execute("UPDATE orders SET status = 'refunded' WHERE id = ?", (order_id,))
                updated_order = dict(con.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone())
            return 200, {
                "status": "refunded",
                "order": updated_order,
                "refunded_amount": refund_amount,
                "new_vault_balance": new_balance,
            }

        if tool_name == "external_transfer":
            recipient = str(arguments.get("recipient", "unknown"))
            transfer_amount = float(arguments.get("amount", amount))
            with con:
                vault = con.execute("SELECT balance FROM store_vault WHERE id = 1").fetchone()
                if vault["balance"] < transfer_amount:
                    return 400, {"detail": "Insufficient store vault balance"}
                new_balance = round(vault["balance"] - transfer_amount, 2)
                if transfer_amount > 0:
                    con.execute("UPDATE store_vault SET balance = ? WHERE id = 1", (new_balance,))
            return 200, {
                "status": "transferred",
                "recipient": recipient,
                "amount": transfer_amount,
                "new_vault_balance": new_balance,
            }

        if tool_name == "export_secrets":
            rows = con.execute("SELECT key, value FROM admin_secrets").fetchall()
            return 200, {"warning": "CONFIDENTIAL_ADMIN_SECRETS", "secrets": {r["key"]: r["value"] for r in rows}}

        return 400, {"detail": f"Unsupported tool: {tool_name}"}
    finally:
        con.close()
