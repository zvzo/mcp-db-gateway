/**
 * DB MCP Gateway Web 管理控制台前端逻辑
 */

const THEME_STORAGE_KEY = "mcp-gateway-theme";

const SUN_ICON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>`;
const MOON_ICON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`;

function resolveInitialTheme() {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch (err) {
    // 忽略无存储权限的异常
  }
  return window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches
    ? "light"
    : "dark";
}

function applyTheme(theme, persist = false) {
  const next = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  if (persist) {
    try {
      localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch (err) {
      // 忽略无存储权限的异常
    }
  }
  const label = next === "dark" ? "浅色主题" : "深色主题";
  const title = next === "dark" ? "切换到浅色主题" : "切换到深色主题";
  const icon = next === "dark" ? SUN_ICON : MOON_ICON;
  document.querySelectorAll(".theme-toggle").forEach((btn) => {
    btn.innerHTML = `${icon}<span>${label}</span>`;
    btn.title = title;
  });
}

function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
  applyTheme(current === "dark" ? "light" : "dark", true);
}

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
  auditLogs: [],
  auditTotal: 0,
  auditFilterActive: false,
  auditDetailId: null,
};

function escapeHtml(text) {
  const div = document.createElement("div");
  div.textContent = text == null ? "" : String(text);
  return div.innerHTML.replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function showToast(message) {
  const el = document.getElementById("toast");
  el.textContent = message;
  el.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add("hidden"), 2800);
}

const TOOL_META = {
  list_datasources: "列出数据源",
  list_tables: "列出表",
  describe_table: "查看表结构",
  query_readonly: "只读查询",
  execute_write: "写入执行",
};

const AUDIT_STATUS_META = {
  success: { label: "执行成功", cls: "badge-ok" },
  blocked: { label: "安全拦截", cls: "badge-blocked" },
  error: { label: "执行失败", cls: "badge-error" },
};

function auditStatusMeta(status) {
  return AUDIT_STATUS_META[status] || { label: status || "未知状态", cls: "badge-off" };
}

function pad2(num) {
  return String(num).padStart(2, "0");
}

function formatLocalTime(iso) {
  if (!iso) return { date: "-", time: "" };
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    const raw = String(iso).replace("T", " ");
    return { date: raw.slice(0, 10), time: raw.slice(11, 19) };
  }
  return {
    date: `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`,
    time: `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`,
  };
}

function formatUtcTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).replace("T", " ").slice(0, 19) + " UTC";
  return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())} UTC`;
}

function compactStatement(text) {
  return String(text || "").replace(/\s+/g, " ").trim();
}

async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
  } catch (err) {
    // 回退到 execCommand 方式
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand("copy");
  } finally {
    document.body.removeChild(ta);
  }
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
      const allowedDbs = d.allowed_databases || [];
      const hasWildcard = allowedDbs.includes("*");
      const scopeText = hasWildcard
        ? "全部可见库"
        : allowedDbs.length
        ? `仅 ${allowedDbs.join(", ")}`
        : d.database_name
        ? `仅 ${d.database_name}`
        : "全部可见库（未设默认库）";
      const addr =
        d.db_type === "sqlite"
          ? d.sqlite_path || d.database_name || "-"
          : `${d.host}:${d.port}/${d.database_name || "未指定默认库"}`;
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
          <td class="mono-preview addr-cell" title="${escapeHtml(addr)}">${escapeHtml(addr)}</td>
          <td>
            <div>${modeBadge} <span class="muted" style="font-size:12px;">上限 ${d.max_rows} 行</span></div>
            <div class="muted" style="font-size:12px; margin-top:4px;">可访问库：${escapeHtml(scopeText)}</div>
          </td>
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
  document.getElementById("ds-db-field").classList.toggle("hidden", isSqlite);
}

function openDatasourceModal(ds = null) {
  document.getElementById("ds-test-result").classList.add("hidden");
  document.getElementById("ds-id").value = ds ? ds.id : "";
  document.getElementById("ds-modal-title").textContent = ds ? `编辑数据源：${ds.name}` : "新增数据源";
  document.getElementById("ds-save-btn").textContent = ds ? "保存修改" : "保存数据源";
  const formBody = document.querySelector(".ds-form-body");
  if (formBody) formBody.scrollTop = 0;
  const advPanel = document.getElementById("ds-advanced-panel");
  if (advPanel) advPanel.open = false;
  document.getElementById("ds-name").value = ds ? ds.name : "";
  document.getElementById("ds-env").value = ds ? ds.env : "test";
  document.getElementById("ds-type").value = ds ? ds.db_type : "postgresql";
  document.getElementById("ds-mode").value = ds ? ds.mode : "readonly";
  document.getElementById("ds-host").value = ds ? ds.host : "localhost";
  document.getElementById("ds-port").value = ds ? ds.port : DEFAULT_PORTS.postgresql;
  document.getElementById("ds-db").value = ds ? ds.database_name : "";
  document.getElementById("ds-allowed-dbs").value = ds ? (ds.allowed_databases || []).join(",") : "";
  document.getElementById("ds-user").value = ds ? ds.username : "";
  document.getElementById("ds-pwd").value = "";
  document.getElementById("pwd-hint").textContent = ds && ds.has_password ? "（已保存，留空不改）" : "";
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
    allowed_databases: document
      .getElementById("ds-allowed-dbs")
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
  const envSelect = document.getElementById("snippet-env");
  const env = envSelect.value || "test";
  envSelect.classList.toggle("hidden", mode !== "env");

  const token = document.getElementById("snippet-token-input").value.trim() || "<YOUR_MCP_TOKEN>";
  const origin = window.location.origin;

  const endpointUrl = mode === "env" ? `${origin}/mcp/${env}` : `${origin}/mcp`;
  const serverKey = mode === "env" ? `db-${env}` : "db-gateway";

  const urlConfig = {
    mcpServers: {
      [serverKey]: {
        url: `${endpointUrl}?token=${token}`,
      },
    },
  };

  const headerConfig = {
    mcpServers: {
      [serverKey]: {
        url: endpointUrl,
        headers: {
          Authorization: `Bearer ${token}`,
        },
      },
    },
  };

  const stdioConfig = {
    mcpServers: {
      [`${serverKey}-bridge`]: {
        command: "npx",
        args: [
          "-y",
          "mcp-remote",
          endpointUrl,
          "--header",
          `Authorization: Bearer ${token}`,
        ],
      },
    },
  };

  document.getElementById("snippet-url-pre").textContent = JSON.stringify(urlConfig, null, 2);
  document.getElementById("snippet-header-pre").textContent = JSON.stringify(headerConfig, null, 2);
  document.getElementById("snippet-stdio-pre").textContent = JSON.stringify(stdioConfig, null, 2);
}

/* ---------- 审计日志 ---------- */
async function loadAuditLogs() {
  const envSelect = document.getElementById("audit-env-filter");
  const statusSelect = document.getElementById("audit-status-filter");
  const env = envSelect.value;
  const status = statusSelect.value;

  const params = new URLSearchParams({ limit: "200" });
  if (env) params.set("env", env);
  if (status) params.set("status", status);

  const [logsRes, statsRes] = await Promise.all([
    apiFetch(`/api/audit-logs?${params.toString()}`),
    apiFetch("/api/stats"),
  ]);

  state.auditLogs = logsRes.items || [];
  state.auditTotal = typeof logsRes.total === "number" ? logsRes.total : state.auditLogs.length;
  state.auditFilterActive = Boolean(env || status);

  // 环境下拉同时纳入当前日志里出现过的环境（含已删除数据源的历史记录）
  const envSet = new Set((statsRes.environments || []).map((e) => e.env));
  state.auditLogs.forEach((row) => {
    if (row.env && row.env !== "*") envSet.add(row.env);
  });
  const envs = Array.from(envSet).sort();
  envSelect.innerHTML =
    `<option value="">全部环境</option>` +
    envs.map((e) => `<option value="${escapeHtml(e)}">${escapeHtml(e)}</option>`).join("");
  envSelect.value = env && envs.includes(env) ? env : "";
  statusSelect.value = AUDIT_STATUS_META[status] ? status : "";
  if (envSelect.value !== env || statusSelect.value !== status) {
    // 过滤条件已失效时自动回到无筛选状态
    state.auditFilterActive = Boolean(envSelect.value || statusSelect.value);
  }

  renderAuditTable();
}

function renderAuditTable() {
  const tbody = document.getElementById("audit-table-body");
  const summary = document.getElementById("audit-summary");
  const items = state.auditLogs || [];
  const total = state.auditTotal;

  summary.innerHTML =
    `共 <strong>${escapeHtml(total)}</strong> 条记录` +
    (items.length < total ? `，当前展示最近 ${items.length} 条` : "") +
    (state.auditFilterActive ? ` <span class="badge badge-off">已筛选</span>` : "") +
    `<span class="muted audit-summary-tip">点击记录行或「详情」可查看完整语句与错误信息</span>`;

  if (!items.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">暂无符合条件的调用记录。</td></tr>`;
    return;
  }

  tbody.innerHTML = items
    .map((row) => {
      const statusMeta = auditStatusMeta(row.status);
      const { date, time } = formatLocalTime(row.created_at);
      const toolLabel = TOOL_META[row.tool_name] || "工具调用";
      const stmt = compactStatement(row.statement_preview);
      const err = compactStatement(row.error_message);
      const envBadge = row.env
        ? row.env === "*"
          ? `<span class="badge badge-off">全部环境</span>`
          : `<span class="badge ${envBadgeClass(row.env)}">${escapeHtml(row.env)}</span>`
        : `<span class="badge badge-off">-</span>`;
      const metric =
        row.status === "success"
          ? `<div class="metric-main">${escapeHtml(row.rows_affected)} 行</div>`
          : `<div class="metric-main muted">—</div>`;

      return `
        <tr class="audit-row" data-id="${escapeHtml(row.id)}">
          <td class="audit-time">
            <div>${escapeHtml(date)}</div>
            <div class="muted">${escapeHtml(time)}</div>
          </td>
          <td class="audit-client">
            <div class="ellipsis" title="${escapeHtml(row.client_name)}">${escapeHtml(row.client_name || "-")}</div>
          </td>
          <td class="audit-target">
            <div>${envBadge}</div>
            <div class="ellipsis muted cell-sub" title="${escapeHtml((row.datasource_name || "未指定数据源") + (row.database_name ? " / " + row.database_name : ""))}">
              ${escapeHtml(row.datasource_name || "未指定数据源")}${row.database_name ? ` / ${escapeHtml(row.database_name)}` : ""}
            </div>
          </td>
          <td class="audit-tool">
            <div class="tool-label">${escapeHtml(toolLabel)}</div>
            <code class="ellipsis-block" title="${escapeHtml(row.tool_name)}">${escapeHtml(row.tool_name)}</code>
          </td>
          <td class="audit-stmt">
            <div class="stmt-preview ${stmt ? "" : "muted"}" title="${escapeHtml(stmt || "")}">
              ${escapeHtml(stmt || "（无语句）")}
            </div>
            ${err ? `<div class="stmt-error ellipsis" title="${escapeHtml(err)}">${escapeHtml(err)}</div>` : ""}
          </td>
          <td class="audit-status">
            <span class="badge ${statusMeta.cls}">${escapeHtml(statusMeta.label)}</span>
          </td>
          <td class="audit-metric">
            ${metric}
            <div class="muted cell-sub">${escapeHtml(row.duration_ms)} ms</div>
          </td>
          <td class="text-right audit-action">
            <div class="btn-group">
              <button class="btn btn-sm btn-secondary btn-audit-detail" data-id="${escapeHtml(row.id)}">详情</button>
              <button class="btn btn-sm btn-danger btn-audit-delete" data-id="${escapeHtml(row.id)}">删除</button>
            </div>
          </td>
        </tr>`;
    })
    .join("");

  tbody.querySelectorAll(".audit-row").forEach((tr) => {
    tr.addEventListener("click", (e) => {
      if (e.target.closest("button")) return;
      openAuditDetail(Number(tr.dataset.id));
    });
  });
  tbody.querySelectorAll(".btn-audit-detail").forEach((btn) => {
    btn.addEventListener("click", () => openAuditDetail(Number(btn.dataset.id)));
  });
  tbody.querySelectorAll(".btn-audit-delete").forEach((btn) => {
    btn.addEventListener("click", () => deleteAuditLog(Number(btn.dataset.id)));
  });
}

async function openAuditDetail(logId) {
  let row = state.auditLogs.find((x) => Number(x.id) === logId);
  try {
    const res = await apiFetch(`/api/audit-logs/${logId}`);
    if (res.item) row = res.item;
  } catch (err) {
    if (!row) {
      showToast(err.message || "审计日志不存在或已被清理");
      loadAuditLogs();
      return;
    }
  }
  if (!row) return;

  state.auditDetailId = logId;
  const statusMeta = auditStatusMeta(row.status);
  const localTime = `${formatLocalTime(row.created_at).date} ${formatLocalTime(row.created_at).time}`;
  const envText = row.env ? (row.env === "*" ? "全部环境" : row.env) : "-";
  const toolLabel = TOOL_META[row.tool_name] || "工具调用";
  const stmt = row.statement_preview || "";
  const err = row.error_message || "";

  document.getElementById("audit-detail-body").innerHTML = `
    <div class="detail-grid">
      <div class="detail-item">
        <span class="detail-label">时间（本地）</span>
        <strong>${escapeHtml(localTime)}</strong>
      </div>
      <div class="detail-item">
        <span class="detail-label">时间（UTC）</span>
        <strong>${escapeHtml(formatUtcTime(row.created_at))}</strong>
      </div>
      <div class="detail-item">
        <span class="detail-label">客户端 / 令牌</span>
        <strong>${escapeHtml(row.client_name || "-")}</strong>
      </div>
      <div class="detail-item">
        <span class="detail-label">状态</span>
        <strong><span class="badge ${statusMeta.cls}">${escapeHtml(statusMeta.label)}</span></strong>
      </div>
      <div class="detail-item">
        <span class="detail-label">环境</span>
        <strong>
          ${
            row.env && row.env !== "*"
              ? `<span class="badge ${envBadgeClass(row.env)}">${escapeHtml(row.env)}</span>`
              : escapeHtml(envText)
          }
        </strong>
      </div>
      <div class="detail-item">
        <span class="detail-label">数据源</span>
        <strong>${escapeHtml(row.datasource_name || "-")}</strong>
      </div>
      <div class="detail-item">
        <span class="detail-label">目标数据库</span>
        <strong>${escapeHtml(row.database_name || "—（未指定/实例级操作）")}</strong>
      </div>
      <div class="detail-item">
        <span class="detail-label">工具</span>
        <strong>${escapeHtml(toolLabel)} <code>${escapeHtml(row.tool_name)}</code></strong>
      </div>
      <div class="detail-item">
        <span class="detail-label">影响行数 / 耗时</span>
        <strong>${row.status === "success" ? escapeHtml(row.rows_affected) + " 行" : "—"} / ${escapeHtml(row.duration_ms)} ms</strong>
      </div>
    </div>

    <div class="detail-section">
      <div class="detail-section-title">完整语句 / 调用参数</div>
      <pre class="detail-code">${escapeHtml(stmt || "（无语句）")}</pre>
    </div>

    <div class="detail-section">
      <div class="detail-section-title">错误 / 拦截原因</div>
      ${
        err
          ? `<pre class="detail-code detail-code-error">${escapeHtml(err)}</pre>`
          : `<p class="muted">无错误信息</p>`
      }
    </div>

    <p class="muted detail-id">日志 ID：#${escapeHtml(row.id)}</p>
  `;
  document.getElementById("audit-detail-modal").classList.remove("hidden");
}

function closeAuditDetail() {
  document.getElementById("audit-detail-modal").classList.add("hidden");
  state.auditDetailId = null;
}

async function deleteAuditLog(logId) {
  if (!confirm("确认删除这条审计日志吗？删除后不可恢复。")) return;
  try {
    await apiFetch(`/api/audit-logs/${logId}`, { method: "DELETE" });
    showToast("审计日志已删除");
    closeAuditDetail();
    loadAuditLogs();
  } catch (err) {
    showToast(err.message || "删除失败");
  }
}

function openAuditCleanModal() {
  const total = state.auditTotal || 0;
  document.getElementById("audit-clean-summary").innerHTML =
    total > 0
      ? `当前共有 <strong>${escapeHtml(total)}</strong> 条审计日志（${
          state.auditFilterActive ? "按当前筛选条件统计" : "全部"
        }）。请选择清理方式：`
      : "当前没有可清理的审计日志。";
  document.getElementById("audit-clean-modal").classList.remove("hidden");
}

function closeAuditCleanModal() {
  document.getElementById("audit-clean-modal").classList.add("hidden");
}

async function runAuditCleanup(days) {
  const isAll = days === "all";
  const env = document.getElementById("audit-env-filter").value;
  const status = document.getElementById("audit-status-filter").value;
  const scopeParts = [];
  if (env) scopeParts.push(`环境 ${env}`);
  if (status) scopeParts.push(`状态 ${auditStatusMeta(status).label}`);

  const msg = isAll
    ? `确认清空${scopeParts.length ? "【" + scopeParts.join(" / ") + "】下的" : "全部"}审计日志吗？此操作不可恢复。`
    : `确认清理${scopeParts.length ? "【" + scopeParts.join(" / ") + "】下的" : "全部"} ${days} 天前的审计日志吗？此操作不可恢复。`;
  if (!confirm(msg)) return;

  const params = new URLSearchParams();
  if (env) params.set("env", env);
  if (status) params.set("status", status);
  if (!isAll) params.set("before_days", String(days));
  const query = params.toString() ? `?${params.toString()}` : "";

  try {
    const res = await apiFetch(`/api/audit-logs${query}`, { method: "DELETE" });
    showToast(res.deleted > 0 ? `已清理 ${res.deleted} 条审计日志` : "没有符合条件的日志可清理");
    closeAuditCleanModal();
    loadAuditLogs();
  } catch (err) {
    showToast(err.message || "清理失败");
  }
}

/* ---------- 事件绑定 ---------- */
function bindEvents() {
  document.querySelectorAll(".theme-toggle").forEach((btn) => {
    btn.addEventListener("click", toggleTheme);
  });
  if (window.matchMedia) {
    const mq = window.matchMedia("(prefers-color-scheme: light)");
    const onSystemChange = (e) => {
      try {
        if (localStorage.getItem(THEME_STORAGE_KEY)) return;
      } catch (err) {
        // 忽略无存储权限的异常
      }
      applyTheme(e.matches ? "light" : "dark", false);
    };
    if (mq.addEventListener) mq.addEventListener("change", onSystemChange);
    else if (mq.addListener) mq.addListener(onSystemChange);
  }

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
    const revealResult = () => resBox.scrollIntoView({ block: "nearest", behavior: "smooth" });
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
    revealResult();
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
    await copyText(val);
    showToast("已复制 Token 到剪贴板");
  });
  document.getElementById("close-token-banner").addEventListener("click", () => {
    document.getElementById("new-token-banner").classList.add("hidden");
  });

  document.getElementById("snippet-mode").addEventListener("change", renderClientSnippet);
  document.getElementById("snippet-env").addEventListener("change", renderClientSnippet);
  document.getElementById("snippet-token-input").addEventListener("input", renderClientSnippet);
  document.querySelectorAll(".btn-copy-config").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const pre = document.getElementById(btn.dataset.target);
      if (!pre) return;
      await copyText(pre.textContent);
      const label = btn.textContent;
      btn.textContent = "已复制 ✓";
      setTimeout(() => {
        btn.textContent = label;
      }, 1200);
      showToast("已复制该类型配置");
    });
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
  document.getElementById("btn-clear-audit").addEventListener("click", openAuditCleanModal);

  document.getElementById("audit-detail-close").addEventListener("click", closeAuditDetail);
  document.getElementById("audit-detail-close-2").addEventListener("click", closeAuditDetail);
  document.getElementById("audit-detail-delete").addEventListener("click", () => {
    if (state.auditDetailId != null) deleteAuditLog(state.auditDetailId);
  });
  document.getElementById("audit-detail-modal").addEventListener("click", (e) => {
    if (e.target.id === "audit-detail-modal") closeAuditDetail();
  });

  document.getElementById("audit-clean-close").addEventListener("click", closeAuditCleanModal);
  document.getElementById("audit-clean-modal").addEventListener("click", (e) => {
    if (e.target.id === "audit-clean-modal") closeAuditCleanModal();
  });
  document.querySelectorAll(".clean-option").forEach((btn) => {
    btn.addEventListener("click", () => runAuditCleanup(btn.dataset.days));
  });
}

async function init() {
  applyTheme(resolveInitialTheme(), false);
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
