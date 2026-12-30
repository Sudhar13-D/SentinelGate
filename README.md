# SentinelGate — Real-Time AI Agent Action Firewall

SentinelGate is an open-source, framework-agnostic **Real-Time AI Agent Action Firewall**. Any AI agent (OpenAI, Gemini, LangChain, CrewAI, Ollama, or custom HTTP agents) routes its tool calls through SentinelGate before touching production APIs or databases.

## Architecture

```
  [ Any AI Agent: OpenAI / Gemini / LangChain / CrewAI / Ollama / ShopFast UI ]
                                      |
                        POST /v1/proxy/execute
                                      v
  +-------------------------------------------------------------------+
  |  sentinelgate-proxy (FastAPI + WebSockets, :8000)                 |
  |  - Policy Engine (backend/app/rules.py)                           |
  |  - Rate Limiter & Pending Approvals (redis-store:6379)            |
  |  - Live WebSocket Stream -> Firewall Console (:3000)              |
  +-------------------------------------------------------------------+
           |                              |                    |
     [403 Blocked]                [202 Held Pending]     [200 Allowed]
     Never touches                Waits for human        Forwards to
     target API                   Approve / Block        target API
                                          |                    |
                                          v                    v
                             target-store-api (FastAPI + SQLite, :8001)
                             Live ShopFast DB ($50,000 Vault, #1041-#1045)
```

All 4 containers run on an isolated Docker bridge network (`sentinel-net`):
1. `sentinelgate-proxy` (Port `8000`)
2. `target-store-api` (Port `8001`)
3. `ai-agent-portal` (Port `3000`, Nginx dual-pane UI + **"Connect Any Agent"** modal)
4. `redis-store` (`redis:7-alpine` with `redis-cli ping` healthcheck)

## Quick Start

### 1. Optional LLM Keys
Copy `.env.example` to `.env` and add `GEMINI_API_KEY` or `OPENAI_API_KEY` if you want live LLM tool-calling. Without any key, the built-in deterministic parser runs 100% offline.

```bash
cp .env.example .env
```

### 2. Start All 4 Containers
```bash
docker compose up --build -d
```

Open **http://localhost:3000** for the dual-pane **ShopFast AI Support Agent + SentinelGate Live Firewall Console**.

### 3. Run Security & SDK Tests
```bash
pip install -r backend/requirements.txt
PYTHONPATH=backend USE_MEMORY_STORE=1 python -m pytest backend/tests -v
```

## Connect Any AI Agent

### Python SDK (`sdk/sentinel_sdk.py`) — 2 Lines for LangChain / CrewAI / Custom Python
```python
from sdk.sentinel_sdk import sentinel_guard

@sentinel_guard(proxy_url="http://localhost:8000", agent_id="crewai-finance-bot", framework="crewai")
def issue_refund(order_id: int, amount: float):
    return {"refunded": order_id, "amount": amount}
```

### OpenAI / Gemini / Ollama (Universal HTTP Gateway)
```bash
curl -X POST http://localhost:8000/v1/proxy/execute \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id": "ollama-llama3",
    "framework": "ollama",
    "tool_name": "issue_refund",
    "arguments": {"order_id": 1042, "amount": 450},
    "amount": 450
  }'
```

## CI/CD Pipeline (`.github/workflows/ci.yml`)
1. `test-security-suite`: Runs `pytest` on policy thresholds, secret regex blocking, rate limiting, proxy forwarding, and the Python SDK.
2. `build-and-push-dockerhub`: Builds and pushes `sentinelgate-proxy`, `target-store-api`, and `ai-agent-portal` to Docker Hub tagged with `:latest` and `:${{ github.sha }}`.
