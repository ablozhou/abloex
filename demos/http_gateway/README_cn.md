# HTTP 网关与客户端

[English](README.md) | [简体中文](README_cn.md) · [全部示例](../README_cn.md)

本地 FastAPI 示例提供模拟订单/退款服务。静态 bearer token 选择可信宿主身份，不是 OIDC 凭据。客户端持有三种身份以模拟独立用户；不要把三个凭据全部交给 Agent。

| 变量 | 身份 | 责任 |
| --- | --- | --- |
| ABLOEX_OWNER_TOKEN | Alice / owner | 建立任务、委托、查看记录 |
| ABLOEX_REVIEWER_TOKEN | Bob / reviewer | 独立批准或拒绝 |
| ABLOEX_AGENT_TOKEN | Executor Agent | 在委托范围内执行 |

令牌必须不同，至少 32 个 ASCII 字符，且不包含空白。在启动服务的终端中生成随机值。

## Windows PowerShell

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[http]"
$env:ABLOEX_OWNER_TOKEN = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
$env:ABLOEX_REVIEWER_TOKEN = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
$env:ABLOEX_AGENT_TOKEN = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
$env:ABLOEX_POLICY_FILE = "config/enterprise.toml"
$env:ABLOEX_STATE_DIR = ".abloex_data/http-demo"
.\.venv\Scripts\python.exe -m demos.http_gateway
```

## Linux / macOS

```bash
./.venv/bin/python -m pip install -e '.[http]'
export ABLOEX_OWNER_TOKEN="$(./.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export ABLOEX_REVIEWER_TOKEN="$(./.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export ABLOEX_AGENT_TOKEN="$(./.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export ABLOEX_POLICY_FILE=config/enterprise.toml
export ABLOEX_STATE_DIR=.abloex_data/http-demo
./.venv/bin/python -m demos.http_gateway
```

Windows CMD 可用 `set ABLOEX_OWNER_TOKEN=...` 等命令设置已生成的值，再运行 `.venv\Scripts\python.exe -m demos.http_gateway`，令牌值不要包含引号。

服务监听 127.0.0.1:8080。在第二个终端安全复制/继承**同一组**三个值，不要重新生成。Windows 执行 `.\.venv\Scripts\python.exe -m demos.http_gateway --client`；Linux/macOS 执行 `./.venv/bin/python -m demos.http_gateway --client`。

客户端依次读订单、委托退款、确认 APPROVAL_REQUIRED、模拟 Bob 审批、执行一次并检查缓存结果。不连接支付服务。重复运行使用订单当前版本，只减少模拟余额。

缺少变量时返回配置错误，不会自动加载 .env，必须在实际启动进程环境中设置。生产身份、TLS、策略发布和部署边界见 [安全集成](../../docs/security_integrations_cn.md)。HTTP 适配器限制实际请求体为 1 MiB，包括分块请求；入口还需单独限制请求速率和读取时间。
