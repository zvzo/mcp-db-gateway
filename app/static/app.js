/**
 * DB MCP Gateway Web 管理控制台前端逻辑
 */

const DEFAULT_PORTS = {
  postgresql: 5432,
  mysql: 3306,
  mssql: 1433,
  mongodb: 27017,
  redis: 6379,
  sqlite: 0,
};

const state = {
  datasources: [],
  environments: [],
  tokens: [],
  activeEnvFilter: "",
  activeTab: "overview",
};

function escapeHtml(text) {
  const div = document.createElement("div");
  div.textContent = text == null ? "" : String(text);
  return div.innerHTML;
}

function showToast(message) {
  const el = document.getElementById("toast");
  el.textContent = message;
  el.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add("hidden"), 2800);
}

async function apiFetch(url, options = {}) {
  const resp = await fetch(url, {
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
    ...options,
  });
  if (resp.status === 401 && !url.includes("/api/auth/")) {
    showLoginView();
    throw new Error("登录状态已失效，请重新登录。");
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.detail || data.error || `请求失败 (${resp.status})`);
  }
  return data;
}

function envBadgeClass(env) {
  const known = ["local", "dev", "test", "staging", "prod"];
  return known.includes(env) ? `badge-env-${env}` : "badge-env-default";
}

function showLoginView() {
  document.getElementById("app-shell").classList.add("hidden");
  document.getElementById("login-view").classList.remove("hidden");
}

function showAppShell() {
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("app-shell").classList.remove("hidden");
}

function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabName}`);
  });
  if (tabName === "overview") loadOverview();
  if (tabName === "datasources") loadDatasources();
  if (tabName === "tokens") loadTokens();
  if (tabName === "audit") loadAuditLogs();
}

/* ---------- 概览与环境 ---------- */
async function loadOverview() {
  const data = await apiFetch("/api/stats");
  const s = data.stats;
  state.environments = data.environments || [];

  const statsHtml = [
    { label: "环境数量", value: s.environments_count },
    { label: "已启用数据源", value: `${s.datasources_active} / ${s.datasources_total}` },
    { label: "有效 AI 令牌", value: s.active_tokens },
    { label: "累计调用 / 拦截", value: `${s.total_calls} / ${s.blocked_calls}` },
  ]
    .map(
      (item) => `
      <div class="stat-card">
        <div class="stat-label">${escapeHtml(item.label)}</div>
        <div class="stat-value">${escapeHtml(item.value)}</div>
      </div>`
    )
    .join("");
  document.getElementById("stats-grid").innerHTML = statsHtml;

  const envContainer = document.getElementById("env-cards");
  if (!state.environments.length) {
    envContainer.innerHTML = `<p class="muted">暂无环境配置，点击右上角「+ 新增数据源」开始配置。</p>`;
    return;
  }

  envContainer.innerHTML = state.environments
    .map(
      (e) => `
      <div class="env-card" data-env="${escapeHtml(e.env)}">
        <div class="env-card-top">
          <span class="badge ${envBadgeClass(e.env)}">${escapeHtml(e.env)}</span>
          <span class="muted">${e.active_count}/${e.total} 在线</span>
        </div>
        <div class="muted">MCP 路由：<code>/mcp/${escapeHtml(e.env)}</code></div>
        <div class="muted" style="margin-top:6px;">可写数据源：${e.writable_count}</div>
      </div>`
    )
    .join("");

  envContainer.querySelectorAll(".env-card").forEach((card) => {
    card.addEventListener("click", () => {
      state.activeEnvFilter = card.dataset.env || "";
      switchTab("datasources");
    });
  });
}

/* ---------- 数据源管理 ---------- */
async function loadDatasources() {
  const [dsRes, statsRes] = await Promise.all([
    apiFetch("/api/datasources"),
    apiFetch("/api/stats"),
  ]);
  state.datasources = dsRes.items || [];
  state.environments = statsRes.environments || [];

  renderEnvChips();
  renderDatasourceTable();
}

function renderEnvChips() {
  const envs = [...new Set(state.datasources.map((d) => d.env))].sort();
  const container = document.getElementById("ds-env-filters");
  const chips = [{ label: "全部环境", val: "" }, ...envs.map((e) => ({ label: e, val: e }))];
  container.innerHTML = chips
    .map(
      (c) => `
      <button class="chip ${state.activeEnvFilter === c.val ? "active" : ""}" data-env="${escapeHtml(c.val)}">
        ${escapeHtml(c.label)}
      </button>`
    )
    .join("");
  container.querySelectorAll(".chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activeEnvFilter = btn.dataset.env || "";
      renderEnvChips();
      renderDatasourceTable();
    });
  });
}

function renderDatasourceTable() {
  const tbody = document.getElementById("ds-table-body");
  const filtered = state.activeEnvFilter
    ? state.datasources.filter((d) => d.env === state.activeEnvFilter)
    : state.datasources;

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">当前筛选下暂无数据源。</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .map((d) => {
      const addr =
        d.db_type === "sqlite"
          ? d.sqlite_path || d.database_name
          : `${d.host}:${d.port}/${d.database_name}`;
      const modeBadge =
        d.mode === "readonly"
          ? `<span class="badge badge-ro">只读</span>`
          : `<span class="badge badge-rw">读写</span>`;
      const statusBadge = d.enabled
        ? `<span class="badge badge-ok">启用</span>`
        : `<span class="badge badge-off">停用</span>`;
      return `
        <tr>
          <td>
            <strong>${escapeHtml(d.name)}</strong>
            ${d.description ? `<div class="muted" style="font-size:12px;">${escapeHtml(d.description)}</div>` : ""}
          </td>
          <td><span class="badge ${envBadgeClass(d.env)}">${escapeHtml(d.env)}</span></td>
          <td><code>${escapeHtml(d.db_type)}</code></td>
          <td class="mono-preview" title="${escapeHtml(addr)}">${escapeHtml(addr)}</td>
          <td>${modeBadge} <span class="muted" style="font-size:12px;">上限 ${d.max_rows} 行</span></td>
          <td>${statusBadge}</td>
          <td class="text-right">
            <div class="btn-group">
              <button class="btn btn-sm btn-secondary btn-test-ds" data-id="${escapeHtml(d.id)}">测连</button>
              <button class="btn btn-sm btn-secondary btn-edit-ds" data-id="${escapeHtml(d.id)}">编辑</button>
              <button class="btn btn-sm btn-danger btn-del-ds" data-id="${escapeHtml(d.id)}" data-name="${escapeHtml(d.name)}">删除</button>
            </div>
          </td>
        </tr>`;
    })
    .join("");

  tbody.querySelectorAll(".btn-test-ds").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "测试中...";
      try {
        const res = await apiFetch(`/api/datasources/${btn.dataset.id}/test`, { method: "POST" });
        if (res.ok) {
          showToast(`连接成功 (${res.latency_ms}ms): ${res.version}`);
        } else {
          showToast(`连接失败: ${res.error}`);
        }
      } catch (err) {
        showToast(err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = "测连";
      }
    });
  });

  tbody.querySelectorAll(".btn-edit-ds").forEach((btn) => {
    btn.addEventListener("click", () => {
      const ds = state.datasources.find((x) => x.id === btn.dataset.id);
      if (ds) openDatasourceModal(ds);
    });
  });

  tbody.querySelectorAll(".btn-del-ds").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!confirm(`确认删除数据源「${btn.dataset.name}」吗？`)) return;
      await apiFetch(`/api/datasources/${btn.dataset.id}`, { method: "DELETE" });
      showToast("数据源已删除");
      loadDatasources();
    });
  });
}

function toggleDbFields(dbType) {
  const isSqlite = dbType === "sqlite";
  document.getElementById("network-fields").classList.toggle("hidden", isSqlite);
  document.getElementById("sqlite-fields").classList.toggle("hidden", !isSqlite);
}

function openDatasourceModal(ds = null) {
  document.getElementById("ds-test-result").classList.add("hidden");
  document.getElementById("ds-id").value = ds ? ds.id : "";
  document.getElementById("ds-modal-title").textContent = ds ? `编辑数据源：${ds.name}` : "新增数据源";
  document.getElementById("ds-name").value = ds ? ds.name : "";
  document.getElementById("ds-env").value = ds ? ds.env : "test";
  document.getElementById("ds-type").value = ds ? ds.db_type : "postgresql";
  document.getElementById("ds-mode").value = ds ? ds.mode : "readonly";
  document.getElementById("ds-host").value = ds ? ds.host : "localhost";
  document.getElementById("ds-port").value = ds ? ds.port : DEFAULT_PORTS.postgresql;
  document.getElementById("ds-db").value = ds ? ds.database_name : "";
  document.getElementById("ds-user").value = ds ? ds.username : "";
  document.getElementById("ds-pwd").value = "";
  document.getElementById("pwd-hint").textContent = ds && ds.has_password ? "（已保存加密密码，留空保持不变）" : "";
  document.getElementById("ds-sqlite-path").value = ds ? ds.sqlite_path : "";
  document.getElementById("ds-max-rows").value = ds ? ds.max_rows : 100;
  document.getElementById("ds-timeout").value = ds ? ds.timeout_seconds : 15;
  document.getElementById("ds-masked").value = ds
    ? (ds.masked_columns || []).join(",")
    : "password,passwd,secret,token,api_key,private_key";
  document.getElementById("ds-desc").value = ds ? ds.description : "";
  document.getElementById("ds-block-dangerous").checked = ds ? ds.block_dangerous : true;
  document.getElementById("ds-enabled").checked = ds ? ds.enabled : true;

  toggleDbFields(document.getElementById("ds-type").value);
  document.getElementById("ds-modal").classList.remove("hidden");
}

function closeDatasourceModal() {
  document.getElementById("ds-modal").classList.add("hidden");
}

function collectDatasourcePayload() {
  const pwd = document.getElementById("ds-pwd").value;
  return {
    name: document.getElementById("ds-name").value.trim(),
    env: document.getElementById("ds-env").value.trim().toLowerCase(),
    db_type: document.getElementById("ds-type").value,
    mode: document.getElementById("ds-mode").value,
    host: document.getElementById("ds-host").value.trim(),
    port: parseInt(document.getElementById("ds-port").value || "0", 10),
    database_name: document.getElementById("ds-db").value.trim(),
    username: document.getElementById("ds-user").value.trim(),
    password: pwd === "" ? null : pwd,
    sqlite_path: document.getElementById("ds-sqlite-path").value.trim(),
    max_rows: parseInt(document.getElementById("ds-max-rows").value || "100", 10),
    timeout_seconds: parseInt(document.getElementById("ds-timeout").value || "15", 10),
    masked_columns: document
      .getElementById("ds-masked")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    description: document.getElementById("ds-desc").value.trim(),
    block_dangerous: document.getElementById("ds-block-dangerous").checked,
    enabled: document.getElementById("ds-enabled").checked,
  };
}

/* ---------- Token 与客户端接入 ---------- */
async function loadTokens() {
  const [tokRes, statsRes] = await Promise.all([
    apiFetch("/api/tokens"),
    apiFetch("/api/stats"),
  ]);
  state.tokens = tokRes.items || [];
  state.environments = statsRes.environments || [];
  renderTokenTable();
  populateSnippetEnvOptions();
  renderClientSnippet();
}

function renderTokenTable() {
  const tbody = document.getElementById("token-table-body");
  if (!state.tokens.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">尚未生成任何 AI 访问令牌，请点击右上角「+ 生成令牌」。</td></tr>`;
    return;
  }
  tbody.innerHTML = state.tokens
    .map((t) => {
      const envs = (t.allowed_envs || []).map((e) => `<code>${escapeHtml(e)}</code>`).join(" ");
      const writeBadge = t.allow_write
        ? `<span class="badge badge-rw">允许写</span>`
        : `<span class="badge badge-ro">仅只读</span>`;
      const statusBadge = t.enabled
        ? `<span class="badge badge-ok">启用</span>`
        : `<span class="badge badge-off">已停用</span>`;
      return `
        <tr>
          <td><strong>${escapeHtml(t.name)}</strong></td>
          <td><code>${escapeHtml(t.token_preview)}</code></td>
          <td>${envs}</td>
          <td>${writeBadge}</td>
          <td class="muted">${t.last_used_at ? escapeHtml(t.last_used_at.slice(0, 19).replace("T", " ")) : "未使用"}</td>
          <td>${statusBadge}</td>
          <td class="text-right">
            <div class="btn-group">
              <button class="btn btn-sm btn-secondary btn-toggle-tok" data-id="${escapeHtml(t.id)}" data-enabled="${t.enabled}">
                ${t.enabled ? "停用" : "启用"}
              </button>
              <button class="btn btn-sm btn-danger btn-del-tok" data-id="${escapeHtml(t.id)}">删除</button>
            </div>
          </td>
        </tr>`;
    })
    .join("");

  tbody.querySelectorAll(".btn-toggle-tok").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const current = btn.dataset.enabled === "true";
      await apiFetch(`/api/tokens/${btn.dataset.id}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: !current }),
      });
      loadTokens();
    });
  });

  tbody.querySelectorAll(".btn-del-tok").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!confirm("确认吊销并删除该令牌？使用该令牌的 AI 客户端将立即失去访问权限。")) return;
      await apiFetch(`/api/tokens/${btn.dataset.id}`, { method: "DELETE" });
      showToast("令牌已吊销");
      loadTokens();
    });
  });
}

function populateSnippetEnvOptions() {
  const select = document.getElementById("snippet-env");
  const envs = state.environments.length
    ? state.environments.map((e) => e.env)
    : ["local", "test", "prod"];
  const prev = select.value;
  select.innerHTML = envs.map((e) => `<option value="${escapeHtml(e)}">${escapeHtml(e)}</option>`).join("");
  if (prev && envs.includes(prev)) select.value = prev;
}

function renderClientSnippet() {
  const mode = document.getElementById("snippet-mode").value;
  const env = document.getElementById("snippet-env").value || "test";
  document.getElementById("snippet-env").classList.toggle("hidden", mode !== "env");

  const token = document.getElementById("snippet-token-input").value.trim() || "<YOUR_MCP_TOKEN>";
  const origin = window.location.origin;

  const endpointUrl = mode === "env" ? `${origin}/mcp/${env}` : `${origin}/mcp`;
  const urlWithToken = `${endpointUrl}?token=${token}`;
  const serverKey = mode === "env" ? `db-${env}` : "db-gateway";

  const antigravityConfig = {
    mcpServers: {
      [serverKey]: {
        url: urlWithToken,
      },
    },
  };

  const headerClientConfig = {
    mcpServers: {
      [serverKey]: {
        url: endpointUrl,
        headers: {
          Authorization: `Bearer ${token}`,
        },
      },
    },
  };

  const stdioBridgeConfig = {
    mcpServers: {
      [`${serverKey}-bridge`]: {
        command: "npx",
        args: [
          "-y",
          "mcp-remote",
          endpointUrl,
          "--header",
          `Authorization:Bearer ${token}`,
        ],
      },
    },
  };

  const text =
    `// 1) Antigravity (mcp_config.json 标准 Streamable HTTP url 配置)\n` +
    JSON.stringify(antigravityConfig, null, 2) +
    `\n\n// 2) 支持自定义 HTTP Header 的客户端（推荐内网部署优先使用 Bearer Header）：\n` +
    JSON.stringify(headerClientConfig, null, 2) +
    `\n\n// 3) 仅支持 Stdio 的老旧客户端桥接配置：\n` +
    JSON.stringify(stdioBridgeConfig, null, 2);

  document.getElementById("client-snippet-pre").textContent = text;
}

/* ---------- 审计日志 ---------- */
async function loadAuditLogs() {
  const env = document.getElementById("audit-env-filter").value;
  const status = document.getElementById("audit-status-filter").value;
  const params = new URLSearchParams({ limit: "100" });
  if (env) params.set("env", env);
  if (status) params.set("status", status);

  const [logsRes, statsRes] = await Promise.all([
    apiFetch(`/api/audit-logs?${params.toString()}`),
    apiFetch("/api/stats"),
  ]);

  const envSelect = document.getElementById("audit-env-filter");
  const curEnv = envSelect.value;
  const envOptions = [`<option value="">全部环境</option>`].concat(
    (statsRes.environments || []).map((e) => `<option value="${escapeHtml(e.env)}">${escapeHtml(e.env)}</option>`)
  );
  envSelect.innerHTML = envOptions.join("");
  envSelect.value = curEnv;

  const tbody = document.getElementById("audit-table-body");
  const items = logsRes.items || [];
  if (!items.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">暂无调用记录。</td></tr>`;
    return;
  }

  tbody.innerHTML = items
    .map((row) => {
      const badgeCls =
        row.status === "success"
          ? "badge-ok"
          : row.status === "blocked"
          ? "badge-blocked"
          : "badge-error";
      const statusLabel =
        row.status === "success" ? "成功" : row.status === "blocked" ? "安全拦截" : "失败";
      return `
        <tr>
          <td class="muted">${escapeHtml(row.created_at.slice(0, 19).replace("T", " "))}</td>
          <td>${escapeHtml(row.client_name)}</td>
          <td>
            ${row.env ? `<span class="badge ${envBadgeClass(row.env)}">${escapeHtml(row.env)}</span>` : ""}
            <span class="muted">${escapeHtml(row.datasource_name || "-")}</span>
          </td>
          <td><code>${escapeHtml(row.tool_name)}</code></td>
          <td>
            <div class="mono-preview" title="${escapeHtml(row.statement_preview)}">${escapeHtml(row.statement_preview)}</div>
            ${row.error_message ? `<div class="error-text" style="font-size:12px;">${escapeHtml(row.error_message)}</div>` : ""}
          </td>
          <td><span class="badge ${badgeCls}">${statusLabel}</span></td>
          <td class="muted">${row.rows_affected} 行 / ${row.duration_ms} ms</td>
        </tr>`;
    })
    .join("");
}

/* ---------- 事件绑定 ---------- */
function bindEvents() {
  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("login-error");
    errEl.classList.add("hidden");
    try {
      const pwd = document.getElementById("login-password").value;
      await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ password: pwd }),
      });
      showAppShell();
      switchTab("overview");
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    await apiFetch("/api/auth/logout", { method: "POST" });
    showLoginView();
  });

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.getElementById("quick-add-ds").addEventListener("click", () => openDatasourceModal());
  document.getElementById("btn-new-ds").addEventListener("click", () => openDatasourceModal());
  document.getElementById("ds-modal-close").addEventListener("click", closeDatasourceModal);
  document.getElementById("ds-modal-cancel").addEventListener("click", closeDatasourceModal);

  document.getElementById("ds-type").addEventListener("change", (e) => {
    const dbType = e.target.value;
    toggleDbFields(dbType);
    if (!document.getElementById("ds-id").value) {
      document.getElementById("ds-port").value = DEFAULT_PORTS[dbType] || 0;
    }
  });

  document.getElementById("btn-test-draft").addEventListener("click", async () => {
    const resBox = document.getElementById("ds-test-result");
    resBox.classList.remove("hidden", "ok", "fail");
    resBox.textContent = "正在尝试连接数据库...";
    try {
      const payload = collectDatasourcePayload();
      const testRes = await apiFetch("/api/datasources/test-connection", {
        method: "POST",
        body: JSON.stringify({
          ds_id: document.getElementById("ds-id").value || null,
          ...payload,
        }),
      });
      if (testRes.ok) {
        resBox.classList.add("ok");
        resBox.textContent = `连接成功！延迟 ${testRes.latency_ms} ms，版本：${testRes.version}`;
      } else {
        resBox.classList.add("fail");
        resBox.textContent = `连接失败：${testRes.error}`;
      }
    } catch (err) {
      resBox.classList.add("fail");
      resBox.textContent = `测试请求异常：${err.message}`;
    }
  });

  document.getElementById("ds-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const dsId = document.getElementById("ds-id").value;
    const payload = collectDatasourcePayload();
    try {
      if (dsId) {
        await apiFetch(`/api/datasources/${dsId}`, {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        showToast("数据源已更新");
      } else {
        await apiFetch("/api/datasources", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        showToast("数据源已创建");
      }
      closeDatasourceModal();
      if (state.activeTab === "overview") loadOverview();
      else loadDatasources();
    } catch (err) {
      showToast(err.message);
    }
  });

  // Token 弹窗
  document.getElementById("btn-new-token").addEventListener("click", () => {
    document.getElementById("token-modal").classList.remove("hidden");
  });
  document.getElementById("token-modal-close").addEventListener("click", () => {
    document.getElementById("token-modal").classList.add("hidden");
  });
  document.getElementById("token-modal-cancel").addEventListener("click", () => {
    document.getElementById("token-modal").classList.add("hidden");
  });

  document.getElementById("token-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = document.getElementById("token-name").value.trim();
    const envs = document
      .getElementById("token-envs")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const allowWrite = document.getElementById("token-allow-write").checked;
    try {
      const res = await apiFetch("/api/tokens", {
        method: "POST",
        body: JSON.stringify({ name, allowed_envs: envs, allow_write: allowWrite }),
      });
      document.getElementById("token-modal").classList.add("hidden");
      document.getElementById("created-token-value").textContent = res.item.token;
      document.getElementById("snippet-token-input").value = res.item.token;
      document.getElementById("new-token-banner").classList.remove("hidden");
      loadTokens();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("copy-created-token").addEventListener("click", async () => {
    const val = document.getElementById("created-token-value").textContent;
    await navigator.clipboard.writeText(val);
    showToast("已复制 Token 到剪贴板");
  });
  document.getElementById("close-token-banner").addEventListener("click", () => {
    document.getElementById("new-token-banner").classList.add("hidden");
  });

  document.getElementById("snippet-mode").addEventListener("change", renderClientSnippet);
  document.getElementById("snippet-env").addEventListener("change", renderClientSnippet);
  document.getElementById("snippet-token-input").addEventListener("input", renderClientSnippet);
  document.getElementById("btn-copy-snippet").addEventListener("click", async () => {
    await navigator.clipboard.writeText(document.getElementById("client-snippet-pre").textContent);
    showToast("已复制配置内容");
  });

  document.getElementById("btn-test-mcp").addEventListener("click", async () => {
    const token = document.getElementById("snippet-token-input").value.trim();
    const statusEl = document.getElementById("mcp-test-status");
    if (!token) {
      statusEl.textContent = "请先在左侧输入有效的 MCP Token";
      return;
    }
    const mode = document.getElementById("snippet-mode").value;
    const env = document.getElementById("snippet-env").value || "test";
    const endpoint = mode === "env" ? `/mcp/${env}` : "/mcp";
    statusEl.textContent = "正在握手...";
    try {
      const initResp = await fetch(endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "web-tester", version: "1.0.0" },
          },
        }),
      });
      const initData = await initResp.json();
      if (!initResp.ok || initData.error) {
        statusEl.textContent = `握手失败：${initData.error?.message || initResp.status}`;
        return;
      }
      const listResp = await fetch(endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
      });
      const listData = await listResp.json();
      const count = (listData.result?.tools || []).length;
      statusEl.textContent = `握手成功！协议 ${initData.result?.protocolVersion}，可用工具 ${count} 个`;
    } catch (err) {
      statusEl.textContent = `请求错误：${err.message}`;
    }
  });

  document.getElementById("audit-env-filter").addEventListener("change", loadAuditLogs);
  document.getElementById("audit-status-filter").addEventListener("change", loadAuditLogs);
  document.getElementById("btn-refresh-audit").addEventListener("click", loadAuditLogs);
}

async function init() {
  bindEvents();
  try {
    const auth = await apiFetch("/api/auth/me");
    if (auth.authenticated) {
      showAppShell();
      loadOverview();
    } else {
      showLoginView();
    }
  } catch {
    showLoginView();
  }
}

init();
