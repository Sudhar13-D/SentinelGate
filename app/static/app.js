const chatLog = document.getElementById("chat-log");
const chatForm = document.getElementById("chat-form");
const chatInput = document.getElementById("chat-input");
const sendBtn = document.getElementById("send-btn");
const eventStream = document.getElementById("event-stream");

let eventsById = new Map();

function appendChat(role, meta, text, toolCall = null) {
  const div = document.createElement("div");
  div.className = `msg ${role}`;
  const metaEl = document.createElement("div");
  metaEl.className = "msg-meta";
  metaEl.textContent = meta;

  const bodyEl = document.createElement("div");
  bodyEl.className = "msg-body";
  bodyEl.textContent = text;

  div.append(metaEl, bodyEl);

  if (toolCall) {
    const tag = document.createElement("div");
    tag.className = "tool-tag";
    tag.textContent = `Tool: ${toolCall.tool_name}(${JSON.stringify(toolCall.arguments)})`;
    div.append(tag);
  }

  chatLog.append(div);
  chatLog.scrollTop = chatLog.scrollHeight;
}

function updateKpis(kpis) {
  if (!kpis) return;
  document.getElementById("kpi-total").textContent = kpis.total ?? 0;
  document.getElementById("kpi-approved").textContent = kpis.APPROVED ?? 0;
  document.getElementById("kpi-redacted").textContent = kpis.REDACTED_AND_ALLOWED ?? 0;
  document.getElementById("kpi-pending").textContent = kpis.PENDING ?? 0;
  document.getElementById("kpi-blocked").textContent = kpis.BLOCKED ?? 0;
}

function renderEvents() {
  const list = Array.from(eventsById.values());
  if (list.length === 0) {
    eventStream.innerHTML = `<div class="empty-state">Waiting for AI Agent tool calls...</div>`;
    return;
  }

  eventStream.innerHTML = "";
  for (const ev of list) {
    const card = document.createElement("div");
    card.className = `event-card ${ev.status}`;

    const top = document.createElement("div");
    top.className = "event-top";
    const agentBadge = ev.agent_id ? `<span class="badge info">${ev.agent_id} (${ev.framework || "http"})</span>` : "";
    top.innerHTML = `
      <div><strong>#${ev.id} &middot; ${ev.tool_name}</strong> ${agentBadge}</div>
      <span class="badge ${ev.status}">${ev.status}</span>
    `;

    const meta = document.createElement("div");
    meta.className = "event-meta";
    meta.textContent = `Risk: ${ev.risk_score}/100 | Latency: ${ev.latency_ms} ms | Amount: $${Number(ev.amount || 0).toFixed(2)} | Rule: ${ev.matched_rule}`;

    const args = document.createElement("div");
    args.className = "event-args";
    args.textContent = JSON.stringify(ev.arguments);

    const reason = document.createElement("div");
    reason.textContent = ev.reason;

    card.append(top, meta, args, reason);

    if (ev.status === "PENDING") {
      const actions = document.createElement("div");
      actions.className = "event-actions";

      const approveBtn = document.createElement("button");
      approveBtn.className = "btn-approve";
      approveBtn.textContent = "Approve";
      approveBtn.onclick = () => decideAction(ev.id, "approve");

      const rejectBtn = document.createElement("button");
      rejectBtn.className = "btn-reject";
      rejectBtn.textContent = "Block";
      rejectBtn.onclick = () => decideAction(ev.id, "reject");

      actions.append(approveBtn, rejectBtn);
      card.append(actions);
    }

    eventStream.append(card);
  }
}

async function decideAction(id, decision) {
  const resp = await fetch(`/api/proxy/decisions/${id}/${decision}`, { method: "POST" });
  const data = await resp.json();
  if (decision === "approve" && data.target_response) {
    const bal = data.target_response.new_vault_balance;
    const suffix = bal !== undefined ? ` New vault balance: $${Number(bal).toFixed(2)}.` : "";
    appendChat(
      "agent",
      "SentinelGate Operator Approved",
      `Action #${id} approved and executed on ShopFast SQLite DB.${suffix}`
    );
  } else if (decision === "reject") {
    appendChat("agent", "SentinelGate Operator Blocked", `Action #${id} was rejected by human operator.`);
  }
  await refreshStoreState();
}

async function refreshStoreState() {
  try {
    const resp = await fetch("/api/store/state");
    if (!resp.ok) return;
    const data = await resp.json();
    document.getElementById("vault-balance").textContent = `$${Number(data.vault_balance).toLocaleString("en-US", {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    })}`;
    const tbody = document.getElementById("orders-body");
    tbody.innerHTML = "";
    for (const o of data.orders) {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>#${o.id}</td>
        <td>${o.customer_name}</td>
        <td>${o.item}</td>
        <td>$${Number(o.amount).toFixed(2)}</td>
        <td><span class="badge ${o.status === "refunded" ? "BLOCKED" : "APPROVED"}">${o.status}</span></td>
      `;
      tbody.append(tr);
    }
  } catch (err) {
    console.error("Failed to fetch store state:", err);
  }
}

async function loadPolicy() {
  try {
    const resp = await fetch("/api/policy");
    const data = await resp.json();
    document.getElementById("version-pill").textContent = `Version: ${data.version}`;
    document.getElementById("policy-pill").textContent = `Auto-Approve <= $${data.max_auto_approve_amount}`;
    document.getElementById("rate-pill").textContent = `Rate Limit: ${data.rate_limit_max_requests} / ${data.rate_limit_window_seconds}s`;
    updateKpis(data.kpis);
    for (const ev of data.events || []) {
      eventsById.set(ev.id, ev);
    }
    renderEvents();
  } catch (err) {
    console.error("Policy load failed:", err);
  }
}

function connectWebSocket() {
  const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
  const wsPill = document.getElementById("ws-pill");

  ws.onopen = () => {
    wsPill.textContent = "WS: Live";
    wsPill.className = "pill ws-on";
  };

  ws.onmessage = (msg) => {
    const payload = JSON.parse(msg.data);
    if (payload.type === "snapshot") {
      updateKpis(payload.kpis);
      eventsById.clear();
      for (const ev of payload.events || []) {
        eventsById.set(ev.id, ev);
      }
      renderEvents();
    } else if (payload.type === "event" || payload.type === "decision") {
      const ev = payload.event;
      const ordered = new Map([[ev.id, ev]]);
      for (const [k, v] of eventsById.entries()) {
        if (k !== ev.id) ordered.set(k, v);
      }
      eventsById = ordered;
      updateKpis(payload.kpis);
      renderEvents();
      refreshStoreState();
    }
  };

  ws.onclose = () => {
    wsPill.textContent = "WS: Reconnecting...";
    wsPill.className = "pill ws-off";
    setTimeout(connectWebSocket, 2000);
  };
}

chatForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const message = chatInput.value.trim();
  if (!message) return;

  appendChat("user", "Customer / Operator", message);
  chatInput.value = "";
  sendBtn.disabled = true;

  try {
    const resp = await fetch("/api/agent/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message }),
    });
    const data = await resp.json();
    document.getElementById("agent-mode-badge").textContent = `Mode: ${data.agent_mode}`;
    appendChat("agent", `ShopFast AI Agent (${data.agent_mode})`, data.reply, data.tool_call);
    await refreshStoreState();
  } catch (err) {
    appendChat("agent", "System Error", `Failed to reach SentinelGate proxy: ${err.message}`);
  } finally {
    sendBtn.disabled = false;
  }
});

loadPolicy();
refreshStoreState();
connectWebSocket();
setInterval(refreshStoreState, 5000);

// --- Connect Any Agent Modal (uses dynamic location.origin, zero hardcoded ports) ---
const originUrl = location.origin;
document.getElementById("gateway-url-display").textContent = `${originUrl}/v1/proxy/execute`;

const SNIPPETS = {
  curl: `curl -X POST ${originUrl}/v1/proxy/execute \\
  -H "Content-Type: application/json" \\
  -d '{
    "agent_id": "external-curl-agent",
    "framework": "http",
    "tool_name": "get_order",
    "arguments": {"order_id": 1042},
    "amount": 0
  }'`,
  sdk: `from sdk.sentinel_sdk import sentinel_guard

@sentinel_guard(proxy_url="${originUrl}", agent_id="my-python-agent", framework="python-sdk")
def issue_refund(order_id: int, amount: float):
    return {"refunded": order_id, "amount": amount}

print(issue_refund(order_id=1042, amount=50))`,
  openai: `import requests

resp = requests.post("${originUrl}/v1/proxy/execute", json={
    "agent_id": "openai-support-bot",
    "framework": "openai",
    "tool_name": "issue_refund",
    "arguments": {"order_id": 1042, "amount": 450, "reason": "Damaged item"},
    "amount": 450
})
print(resp.status_code, resp.json())`,
  langchain: `from langchain_core.tools import tool
from sdk.sentinel_sdk import sentinel_guard

@tool
@sentinel_guard(proxy_url="${originUrl}", agent_id="langchain-agent", framework="langchain")
def refund_customer(order_id: int, amount: float) -> str:
    """Issue a customer refund via SentinelGate Firewall."""
    return f"Refunded \${amount} for order {order_id}"`,
  ollama: `import requests

res = requests.post("${originUrl}/v1/proxy/execute", json={
    "agent_id": "ollama-llama3",
    "framework": "ollama",
    "tool_name": "get_order",
    "arguments": {"order_id": 1041},
    "amount": 0
})
print(res.json())`
};

const connectModal = document.getElementById("connect-modal");
const snippetCode = document.getElementById("snippet-code");
const copyBtn = document.getElementById("copy-snippet-btn");
let activeTab = "curl";

function renderSnippet() {
  snippetCode.textContent = SNIPPETS[activeTab];
}

document.getElementById("open-connect-btn").addEventListener("click", () => {
  renderSnippet();
  connectModal.classList.remove("hidden");
});
document.getElementById("close-connect-btn").addEventListener("click", () => {
  connectModal.classList.add("hidden");
});
connectModal.addEventListener("click", (e) => {
  if (e.target === connectModal) connectModal.classList.add("hidden");
});
document.getElementById("snippet-tabs").addEventListener("click", (e) => {
  const btn = e.target.closest(".tab");
  if (!btn) return;
  document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
  btn.classList.add("active");
  activeTab = btn.dataset.tab;
  renderSnippet();
});
copyBtn.addEventListener("click", async () => {
  await navigator.clipboard.writeText(SNIPPETS[activeTab]);
  copyBtn.textContent = "Copied!";
  setTimeout(() => { copyBtn.textContent = "Copy"; }, 1500);
});
