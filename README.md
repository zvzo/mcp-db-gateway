# Unified DB MCP Gateway

统一的 **Streamable HTTP MCP 数据库网关**，支持 Docker 一键部署、多环境隔离、多数据库接入与可视化 Web 配置管理台，使 Antigravity、Cursor、Claude Code 等不同 AI 客户端无需各自保存数据库密码即可安全访问数据库。

## 核心特性

* **多数据库支持**：PostgreSQL、MySQL / MariaDB、SQLite、SQL Server (MSSQL)、MongoDB、Redis。
* **实例级接入与多库访问**：数据源可不填默认数据库（实例级接入），通过 `list_databases` 查看可访问数据库，并在工具调用中用 `database` 参数切换任意/允许的数据库；也支持在单个数据源上配置多个允许访问的数据库。
* **多环境隔离与双路由模式**：
  * **环境隔离端点**（推荐）：`/mcp/{env}`（如 `/mcp/local`、`/mcp/test`、`/mcp/prod`），物理锁定环境，防止跨环境误操作。
  * **统一聚合端点**：`/mcp`，适合需要在单次会话中跨环境查看数据结构的场景。
* **凭据加密托管**：数据库密码通过 `Fernet` 对称加密持久化在服务端（默认 `/app/data/gateway.db`），AI 客户端与 Web 界面均不回显明文密码。
* **多层安全护栏**：
  * **Token 级权限控制**：可为不同 AI 客户端签发独立 Bearer Token，绑定允许访问的环境范围与读写开关。
  * **数据源级只读/读写隔离**：只读模式通过 `sqlparse` 词法校验拦截多语句注入、`WITH` CTE 写操作、`SELECT ... INTO`、Redis 写命令与 MongoDB `$out`/`$merge`。
  * **结果自动截断与敏感字段脱敏**：支持按数据源配置 `max_rows`、`timeout_seconds` 和 `masked_columns`（自动替换为 `***`）。
* **内置 Web 配置界面**：支持可视化数据源 CRUD、在线连接测试、Token 签发、AI 客户端配置 JSON 一键生成、在线 MCP 握手测试与完整审计日志查询。

---

## 快速开始（Docker 部署）

### 1. 准备环境变量

```bash
cp .env.example .env
```

按需修改 `.env` 中的配置：
* `GATEWAY_PORT`：对外暴露端口（默认 `8080`）。
* `ADMIN_PASSWORD`：Web 管理台登录密码（建议修改为强密码）。
* `GATEWAY_MASTER_KEY`：加密数据库密码的主密钥（留空时首次启动会自动生成并保存到持久化卷 `/app/data/.master.key`）。

### 2. 启动网关

```bash
docker compose up -d --build
```

> 若想同时拉起内置示例 PostgreSQL 与 MySQL 容器用于本地联调，可执行：
> ```bash
> docker compose --profile demo up -d --build
> ```

### 3. 打开 Web 配置界面

浏览器访问 `http://localhost:8080`，使用 `ADMIN_PASSWORD` 登录：

1. 在 **「数据源管理」** 中添加各环境数据库（如 `local`、`test`、`prod`），建议测试与生产环境勾选 **只读模式**，并点击 **「测试连接」** 确认连通。
2. 在 **「Token 与接入」** 中生成 AI 客户端访问令牌，勾选允许访问的环境。
3. 在页面下方直接复制生成的 JSON 配置，粘贴到你的 AI 客户端配置中即可使用。

---

## 在 Antigravity 中接入

将配置写入全局 `~/.gemini/config/mcp_config.json`（或插件内的 `mcp_config.json`）：

```json
{
  "mcpServers": {
    "db-test-ro": {
      "url": "http://localhost:8080/mcp/test?token=mcp_你的令牌"
    }
  }
}
```

> 若客户端支持自定义 HTTP Header，也可配置 `"url": "http://localhost:8080/mcp/test"` 并附加请求头 `Authorization: Bearer mcp_你的令牌`；若仅支持 Stdio，可通过 `mcp-remote` 桥接。

---

## 暴露的 MCP 工具清单

| 工具名 | 说明 | 通用参数 | 权限要求 |
| :--- | :--- | :--- | :--- |
| `list_datasources` | 列出当前令牌有权访问的环境与数据源，包含 `default_database`、`database_access`、`allowed_databases` | `env` | 所有有效令牌 |
| `list_databases` | 列出指定数据源上允许访问的数据库（实例级操作）；未设置默认库时必须先调用它 | `datasource`、`env` | 所有有效令牌 |
| `list_tables` | 列出指定数据库中的表、集合或 Redis 采样键 | `datasource`、`database`、`env` | 所有有效令牌 |
| `describe_table` | 查看表字段结构或 Redis 键类型/TTL | `table`、`datasource`、`database`、`env` | 所有有效令牌 |
| `query_readonly` | 执行只读查询（强制单句、自动截断与脱敏） | `statement`、`datasource`、`database`、`env` | 所有有效令牌 |
| `execute_write` | 执行写入/DDL（受无 `WHERE` 删改与删库护栏拦截） | `statement`、`datasource`、`database`、`env` | **仅当** Token 允许写 **且** 数据源为 `readwrite` 时可用 |

### 数据库选择与访问范围规则（无隐藏默认库）

数据源有两个相关字段：`database_name`（默认数据库，可留空）与 `allowed_databases`（允许访问的数据库列表，可多个）。

**允许范围判定（按优先级）：**
1. `allowed_databases` 包含 `*` → 允许访问实例上全部可见数据库；
2. `allowed_databases` 非空 → 仅允许列表内的数据库；
3. `allowed_databases` 为空且填写了 `database_name` → 仅允许该默认数据库（兼容原有单库配置）；
4. `allowed_databases` 为空且 `database_name` 留空 → 实例级接入，允许访问实例上全部可见数据库。

**目标数据库解析：**
- 调用工具时显式传入 `database` → 先校验是否在允许范围内，越权返回「安全拦截」并记入审计日志；
- 未传 `database` 但数据源设置了默认数据库 → 使用默认数据库；
- 未传 `database` 且未设置默认数据库 → 直接报错并提示先调用 `list_databases`，**不会静默回退到任何默认库**。
- 未指定 `datasource` 且同环境存在多个数据源时：若传入了 `database` 且仅有一个数据源允许该库，自动匹配该数据源；否则报错要求明确指定 `datasource`。
- 实际访问的数据库会记录在审计日志的 `database_name` 字段中，并在管理台详情弹窗展示。

**各类型说明：**
- PostgreSQL / MySQL / SQL Server：`database` 为库名，`list_databases` 分别查询 `pg_database`、`SHOW DATABASES`、`sys.databases`。
- MongoDB：`database` 为库名，`list_databases` 使用 `listDatabaseNames`（也兼容在查询 JSON 体内传入 `database` 字段）。
- Redis：`database` 为数字 DB 索引（如 `0`、`1`），`allowed_databases` 也填索引字符串；`list_databases` 返回可用索引（默认按 `CONFIG GET databases`，失败回退 16 个）。
- SQLite：单文件数据库，`database` 可省略或填写数据库文件名/去扩展名文件名；`list_databases` 返回当前文件名。
- 仅 `test_connection` 与 `list_databases` 属于实例级操作：若数据源未设置默认库，PG 使用 `postgres`、MSSQL 使用 `master`、Redis 使用 DB 0 建立临时连接，仅用于连通性检查或查询数据库清单，不会用于任何用户数据读写。

### 审计日志说明

- 管理台「审计日志」支持按环境/状态筛选、点击记录查看完整语句与错误原因。
- 清理日志时可选择「清理 30 天前 / 7 天前 / 清空全部」，清理范围会遵循当前的环境/状态筛选条件，并在确认框中明确提示；删除操作不可恢复。

---

## 目录结构

```text
.
├── app/
│   ├── main.py             # FastAPI 应用入口
│   ├── config.py           # 环境变量配置
│   ├── security.py         # Fernet 加密、Token 校验与 SQL/NoSQL 安全护栏
│   ├── storage.py          # SQLite 元数据与审计日志存储
│   ├── db_adapters.py      # PostgreSQL/MySQL/SQLite/MSSQL/MongoDB/Redis 适配器
│   ├── mcp_protocol.py     # Streamable HTTP MCP 协议路由 (/mcp, /mcp/{env})
│   ├── admin_api.py        # Web 管理台 REST API
│   └── static/             # 零外网依赖 Web 配置控制台
├── tests/
│   └── test_gateway.py     # 安全护栏与端到端 MCP 协议测试
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── .env.example
```

## 运行单元测试（容器内）

```bash
docker compose run --rm mcp-gateway python -m unittest discover -s tests -v
```
