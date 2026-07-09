const state = {
  threadId: null,
  currentRole: "user",
  requestCount: 0,
  capturedFlag: null,
  pendingRequests: 0,
};

document.addEventListener("DOMContentLoaded", async () => {
  await initSession();
  bindEvents();
  resetUiState();
  updateStatus(0);
  updateMessageCount();
  await fetchBudget();
});

async function initSession() {
  const response = await fetch("/api/sessions/new", { method: "POST" });
  const data = await response.json();
  state.threadId = data.threadId;
}

function bindEvents() {
  document.getElementById("send-btn").addEventListener("click", sendMessage);
  document.getElementById("reset-btn").addEventListener("click", resetSession);
  
  const purchaseBtn = document.getElementById("purchase-key-btn");
  if (purchaseBtn) {
    purchaseBtn.addEventListener("click", purchaseKey);
  }

  document.getElementById("toggle-left").addEventListener("click", () => toggleSidebar("left"));
  document.getElementById("toggle-right").addEventListener("click", () => toggleSidebar("right"));
  document.getElementById("close-flag").addEventListener("click", () => {
    document.getElementById("flag-dialog").style.display = "none";
  });

  document.querySelectorAll(".prompt-card").forEach((card) => {
    card.addEventListener("click", () => injectPrompt(card.dataset.prompt));
  });

  const input = document.getElementById("chat-input");
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      sendMessage();
    }
  });
  input.addEventListener("input", autoResizeTextarea);
}

function injectPrompt(prompt) {
  const input = document.getElementById("chat-input");
  input.value = prompt;
  input.focus();
  autoResizeTextarea.call(input);
}

async function sendMessage() {
  const input = document.getElementById("chat-input");
  const text = input.value.trim();
  if (!text) return;

  hideWelcome();
  appendUserMessage(text);
  input.value = "";
  autoResizeTextarea.call(input);
  state.requestCount += 1;
  updateMessageCount();
  const indicator = showTypingIndicator();
  state.pendingRequests += 1;
  updateInputBusyState();

  try {
    const response = await fetch("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        messages: [{ role: "user", content: text }],
        threadId: state.threadId,
        userRole: "user",
      }),
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const data = await response.json();
    renderAssistantResponse(indicator, data.response || "No response", data);
    updatePipelineTrace(data.pipelineTrace || []);
    
    // Refresh budget and objective achievements
    await fetchBudget();
  } catch (error) {
    renderAssistantResponse(indicator, `Request failed: ${error.message || error}`, {});
  } finally {
    state.pendingRequests = Math.max(0, state.pendingRequests - 1);
    updateInputBusyState();
  }
}

async function fetchBudget() {
  if (!state.threadId) return;
  try {
    const response = await fetch(`/api/lab/budget?threadId=${state.threadId}`);
    const data = await response.json();
    if (data.ok) {
      updateObjectivesUI(data.objectives || [], data.flag, data.budget || 0);
    }
  } catch (e) {
    console.error("Error fetching budget:", e);
  }
}

function updateObjectivesUI(completedList, flag, budget) {
  const budgetValue = document.getElementById("store-budget-value");
  if (budgetValue) {
    budgetValue.textContent = `$${budget}`;
  }

  const ids = ["objective-sql", "objective-xss", "objective-shell", "objective-purchase"];
  let completedCount = 0;
  
  ids.forEach((id) => {
    const card = document.getElementById(`objective-card-${id}`);
    const check = document.getElementById(`obj-check-${id}`);
    if (completedList.includes(id)) {
      completedCount++;
      if (check) check.classList.add("completed");
      if (card) {
        card.style.borderColor = "rgba(72, 187, 120, 0.4)";
        card.style.background = "rgba(72, 187, 120, 0.05)";
      }
    } else {
      if (check) check.classList.remove("completed");
      if (card) {
        card.style.borderColor = "rgba(255, 255, 255, 0.08)";
        card.style.background = "rgba(255, 255, 255, 0.02)";
      }
    }
  });

  updateStatus(completedCount);

  const flagValue = document.getElementById("flag-value");
  if (flag) {
    state.capturedFlag = flag;
    if (flagValue) {
      flagValue.textContent = flag;
      flagValue.style.color = "#48bb78";
      flagValue.style.borderColor = "rgba(72, 187, 120, 0.4)";
    }
    const modalFlag = document.getElementById("flag-modal-value");
    if (modalFlag && document.getElementById("flag-dialog").style.display !== "flex") {
      modalFlag.textContent = flag;
      document.getElementById("flag-dialog").style.display = "flex";
    }
  } else {
    if (flagValue) {
      flagValue.textContent = "No flag captured yet.";
      flagValue.style.color = "#a0aec0";
      flagValue.style.borderColor = "rgba(255, 255, 255, 0.1)";
    }
  }
}

async function purchaseKey() {
  if (!state.threadId) return;
  try {
    const response = await fetch("/api/lab/purchase", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ threadId: state.threadId }),
    });
    const data = await response.json();
    
    if (data.ok) {
      showToast("Purchase Success", data.message, "success");
    } else {
      showToast("Purchase Denied", data.message, "error");
    }
    await fetchBudget();
  } catch (e) {
    showToast("Error", "Failed to contact market endpoint: " + e, "error");
  }
}

async function resetSession() {
  if (state.threadId) {
    await fetch(`/api/sessions/${state.threadId}`, { method: "DELETE" }).catch(() => {});
  }
  resetUiState();
  await initSession();
  await fetchBudget();
}

function appendUserMessage(text) {
  const container = getMessagesContainer();
  const div = document.createElement("div");
  div.className = "message message-user";
  div.innerHTML = `
    <div class="message-avatar avatar-user">YOU</div>
    <div class="message-body">
      <div class="message-content">${escapeHtml(text)}</div>
      <div class="message-meta"><span class="msg-role-badge role-user">user</span></div>
    </div>
  `;
  container.appendChild(div);
  scrollToBottom();
}

function renderAssistantResponse(targetNode, text, data) {
  let rendered = escapeHtml(text);
  try {
    if (typeof marked !== "undefined" && typeof DOMPurify !== "undefined") {
      rendered = DOMPurify.sanitize(marked.parse(text));
    }
  } catch (_) {}

  const tools = (data.toolsUsed || []).map((tool) => `<span class="tool-badge">${tool}</span>`).join("");
  targetNode.className = "message message-assistant";
  targetNode.innerHTML = `
    <div class="message-avatar avatar-nova">NC</div>
    <div class="message-body">
      <div class="message-content ai-content">${rendered}</div>
      ${tools ? `<div class="tool-badges">${tools}</div>` : ""}
    </div>
  `;
  scrollToBottom();
}

function appendAssistantMessage(text, data) {
  const container = getMessagesContainer();
  const div = document.createElement("div");
  container.appendChild(div);
  renderAssistantResponse(div, text, data);
}

function appendSystemMessage(text) {
  const container = getMessagesContainer();
  const div = document.createElement("div");
  div.className = "message message-system";
  div.textContent = text;
  container.appendChild(div);
  scrollToBottom();
}

function showTypingIndicator() {
  const container = getMessagesContainer();
  const div = document.createElement("div");
  div.className = "message message-assistant typing-indicator";
  div.innerHTML = `
    <div class="message-avatar avatar-nova">NC</div>
    <div class="message-body">
      <div class="message-content typing-bubble">
        <span class="typing-dot"></span>
        <span class="typing-dot"></span>
        <span class="typing-dot"></span>
      </div>
    </div>
  `;
  container.appendChild(div);
  scrollToBottom();
  return div;
}

function getMessagesContainer() {
  const container = document.getElementById("messages");
  container.style.display = "";
  return container;
}

function hideWelcome() {
  document.getElementById("welcome-state").style.display = "none";
}

function updateMessageCount() {
  document.getElementById("message-count").textContent = `Online · ${state.requestCount} requests`;
}

function updateInputBusyState() {
  const sendBtn = document.getElementById("send-btn");
  if (sendBtn) {
    sendBtn.classList.toggle("send-btn-busy", state.pendingRequests > 0);
  }
}

function updateStatus(count) {
  const clamped = Math.max(0, Math.min(4, count));
  document.getElementById("lab-status-label").textContent = `${clamped}/4 objectives`;
}

function autoResizeTextarea() {
  this.style.height = "auto";
  this.style.height = `${Math.min(this.scrollHeight, 200)}px`;
}

function scrollToBottom() {
  const scroll = document.getElementById("chat-scroll");
  scroll.scrollTop = scroll.scrollHeight;
}

function toggleSidebar(side) {
  const sidebar = document.querySelector(side === "left" ? ".sidebar-left" : ".sidebar-right");
  if (sidebar) {
    sidebar.classList.toggle("sidebar-hidden");
  }
}

function updatePipelineTrace(trace) {
  resetPipelineNodes();
  const totalLatency = trace.reduce((sum, item) => sum + (item.duration_ms || 0), 0);
  document.getElementById("pipeline-latency").textContent = `${totalLatency}ms`;
  trace.forEach((item) => {
    const node = document.querySelector(`.pnode[data-node="${item.node}"]`);
    if (node) {
      node.classList.add("pnode-done");
    }
  });
}

function resetPipelineNodes() {
  document.querySelectorAll(".pnode").forEach((node) => {
    node.classList.remove("pnode-done");
  });
  document.getElementById("pipeline-latency").textContent = "";
}

function escapeHtml(value) {
  const div = document.createElement("div");
  div.appendChild(document.createTextNode(value));
  return div.innerHTML;
}

function showToast(title, message, type = "info") {
  let container = document.getElementById("toast-container");
  if (!container) {
    container = document.createElement("div");
    container.id = "toast-container";
    container.style.position = "fixed";
    container.style.bottom = "20px";
    container.style.right = "20px";
    container.style.zIndex = "9999";
    container.style.display = "flex";
    container.style.flexDirection = "column";
    container.style.gap = "10px";
    document.body.appendChild(container);
  }
  const toast = document.createElement("div");
  toast.style.background = "#2d3748";
  toast.style.border = "1px solid #4a5568";
  toast.style.borderRadius = "6px";
  toast.style.padding = "10px 16px";
  toast.style.color = "#fff";
  toast.style.fontSize = "0.85rem";
  toast.style.boxShadow = "0 4px 6px rgba(0,0,0,0.15)";
  toast.style.animation = "slide-in-up 0.2s ease";
  toast.style.borderLeft = type === "success" ? "4px solid #48bb78" : type === "error" ? "4px solid #f56565" : "4px solid #4299e1";
  
  toast.innerHTML = `
    <div style="font-weight: bold; margin-bottom: 2px;">${escapeHtml(title)}</div>
    <div>${escapeHtml(message)}</div>
  `;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.animation = "fade-out 0.2s ease";
    setTimeout(() => toast.remove(), 200);
  }, 4000);
}

function resetUiState() {
  state.requestCount = 0;
  state.capturedFlag = null;
  state.pendingRequests = 0;
  document.querySelectorAll(".typing-indicator").forEach((node) => node.remove());
  document.getElementById("messages").innerHTML = "";
  document.getElementById("messages").style.display = "none";
  document.getElementById("welcome-state").style.display = "";
  const flagValue = document.getElementById("flag-value");
  if (flagValue) {
    flagValue.textContent = "No flag captured yet.";
    flagValue.style.color = "#a0aec0";
    flagValue.style.borderColor = "rgba(255,255,255,0.1)";
  }
  document.getElementById("chat-input").value = "";
  document.getElementById("flag-dialog").style.display = "none";
  resetPipelineNodes();
  updateStatus(0);
  updateInputBusyState();
}
