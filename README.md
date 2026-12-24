# Pioneer 项目

注册 / 登录 / 鉴权服务的基础骨架：FastAPI + asyncpg + PostgreSQL，密码使用标准库
`hashlib.scrypt` 加盐哈希，令牌使用 PyJWT（HS256）。

## 环境要求

- Python 3.14
- 可登录的 PostgreSQL 实例
- 依赖：`pip install -r requirements.txt`
  （另需环境已安装 `fastapi`、`uvicorn`、`pydantic`、`pydantic-settings`、`PyJWT`、`pytest`、`anyio`）

## 环境变量

在仓库根目录放置 `.env`（已被 git 忽略，**切勿提交任何密钥**）：

| 变量 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `DATABASE_URL` | 是 | 无 | PostgreSQL 连接串，接受 `postgresql://`、`postgres://` 与 `postgresql+asyncpg://` 前缀 |
| `JWT_SECRET` | 否 | 内置的**开发专用**默认值 | HS256 签名密钥，未设置时使用公开的开发默认值；**生产环境必须设置为私有随机值** |
| `JWT_ALGORITHM` | 否 | `HS256` | 令牌签名算法 |
| `JWT_EXPIRE_SECONDS` | 否 | `3600` | 访问令牌有效期（秒，整数） |
| `DB_SCHEMA` | 否 | `public` | 连接的 `search_path`，决定未限定表名落在哪个 schema |

`.env` 示例（全部为占位符，不要写入真实凭据）：

```dotenv
DATABASE_URL=postgresql+asyncpg://<user>:<password>@127.0.0.1:5432/pioneer
JWT_SECRET=<64 位随机十六进制字符串>
```

日志、异常信息与 CLI 输出中的连接串一律把密码替换为 `***`；`Settings` 的
`repr`/`str` 同样做了脱敏，避免误打印。

## 初始化数据库

```bash
python3 scripts/init_db.py
```

脚本是幂等的：连接同实例的 `postgres` 维护库，目标库不存在时执行 `CREATE DATABASE`、
已存在则跳过，随后连接目标库并按文件名顺序执行 `migrations/*.sql`（DDL 均带
`IF NOT EXISTS`，可重复执行）。

退出码：`0` 成功、`2` 配置错误、`3` 连接失败、`4` 权限不足、`5` 迁移失败、`1` 其他错误。

若报 `permission denied to create database`，说明当前角色没有建库权限，需要
PostgreSQL 超级用户执行一次授权，或直接建库：

```sql
ALTER ROLE <user> CREATEDB;
-- 或者
CREATE DATABASE "pioneer" OWNER <user>;
```

可选参数：`--database-url`、`--schema`、`--migrations-dir`。

## 运行服务

```bash
uvicorn app.main:app --reload
curl http://127.0.0.1:8000/health   # {"status":"ok"}
```

应用生命周期由 `app/main.py` 的 lifespan 管理：启动时创建连接池，关闭时释放。

### 接口

| 方法 | 路径 | 鉴权 | 说明 |
| --- | --- | --- | --- |
| `POST` | `/auth/register` | 无 | 注册用户，返回 `201` 与 `UserResponse`；用户名重复返回 `409` |
| `POST` | `/auth/login` | 无 | 用用户名和密码换取访问令牌，返回 `TokenResponse` |
| `GET` | `/me` | `Bearer` | 返回当前登录用户的 `UserResponse` |
| `GET` | `/health` | 无 | 健康检查 |

登录成功后使用 `Authorization: Bearer <access_token>` 调用受保护接口。
令牌为 HS256 JWT（`sub` 为用户 id 的字符串），有效期由 `JWT_EXPIRE_SECONDS` 决定；
凭证缺失、格式错误、签名无效、已过期或令牌对应的用户不存在时，受保护接口一律返回 `401`
并附带 `WWW-Authenticate: Bearer`。用户名不存在与密码错误在登录接口返回同一条提示，
避免账号枚举。

## 目录结构

```text
app/            配置、连接池、安全工具、模型、依赖与路由
migrations/     按文件名顺序执行的幂等 SQL 迁移
scripts/        init_db.py：建库 + 迁移
tests/          单元测试与数据库集成测试
```

## 测试

```bash
python3 -m pytest -q          # 全部测试
python3 -m pytest -q -rs      # 同时显示跳过原因
```

- 单元测试（`tests/test_base.py`、`tests/test_init_db.py`）不需要数据库，
  `init_db` 的建库/建表与失败路径用假的 asyncpg 服务覆盖。
- 集成测试（`tests/test_db_integration.py`）需要可连通的 PostgreSQL：会在目标库中
  创建独立的 `test_<uuid>` schema、把 `DB_SCHEMA` 指向它、在其中建表并在会话结束时
  `DROP SCHEMA ... CASCADE`，**不会写入 `public`**，也不会修改任何 `.env` 文件。
  数据库不可用时这些测试会被跳过，原因打印在终端汇总中（不会静默通过）。
