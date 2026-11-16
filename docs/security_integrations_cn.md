# 安全集成

[English](security_integrations.md) | [简体中文](security_integrations_cn.md)

适用于当前仓库实现。集成均可选，核心授权不依赖某个 Agent 框架或遥测后端。用虚拟环境按需安装，例如 `python -m pip install -e '.[adk,identity,otel,postgres]'`。

## Agent 框架

SDK、HTTP、MCP、LangGraph、ADK 使用同一个 service。宿主绑定可信主体、任务、委托、工具和资源，模型只提供业务参数。绕过 service 的调用不会被治理，也不会自动被观测。

```python
from abloex.adapters.tools import GovernedTool
bound = GovernedTool(service, principal, task_id, grant_id,
                     "orders.refund", "order:1001", expected_version=1)
result = bound.invoke({"amount": 500}, invocation_id="host-call-123")
# REQUIRES_APPROVAL：交给独立认证的人工审批入口。
# 审批后：bound.resume(result["action_id"])

# 可选 ADK 适配器：
from abloex.adapters.adk import create_adk_tool
adk_tool = create_adk_tool(bound, name="request_refund")
```

ADK 通过工具上下文提供 invocation/function-call ID，同一编号改变参数会冲突。不要同时注册不受控的业务函数。ADK 确认不能替代 AbloEx 审批。工具适配器不会自动检查 ADK 普通模型调用，需要时应把模型请求接入受控 `ModelGateway`。

MCP 绑定一个可信身份，不提供审批工具。LangGraph 检查点保存动作引用，resume 数据不能授予审批；宿主需保护检查点和会话访问。不包含远程 MCP OAuth 或自动发现、监控所有 Agent 的服务。

## 内容检查与模型调用

`GuardPipeline` 区分 clean、flagged、failed、uninspected。必需检测失败或不支持输入时抛出 `CONTENT_UNINSPECTED`，observe 模式也不例外。block 拒绝命中；redact 要求所有检测器接受替换内容；observe 允许命中内容通过但记录元数据。检测通过不增加权限。

```python
from abloex.content import GuardPipeline, LocalRuleGuard
local_guard = GuardPipeline([LocalRuleGuard()])
# AbloEx(..., input_guard=local_guard, output_guard=local_guard)
```

工具输入在提议和执行相关复检阶段检查。服务不会悄悄改写已审批参数；输入 guard 版本改变后需要新动作。业务成功后输出被阻止时，内容隐藏但执行仍为 SUCCEEDED，不应重试该业务效果。

`ModelGateway` 是 model.generate 连接器，绑定宿主模型函数、目的地、分类和输入/输出 guard，像普通工具一样注册权限。函数负责凭据、超时和下游幂等；分类必须匹配可信资源分类。目前预算统计调用次数/连接器单位，不是实际模型 token。

`LocalRuleGuard` 只是少量中英文确定性规则和模式脱敏，不是完整 DLP 或语义注入检测器，不覆盖任意文档、图像和编码攻击。[离线流水线](../demos/security_pipeline/README_cn.md) 展示实际行为，不调用真实模型。

### 可选 Model Armor 文本适配器

```python
from abloex.plugins.model_armor import ModelArmorGuard
armor = ModelArmorGuard(
    template="projects/YOUR_PROJECT/locations/us-central1/templates/YOUR_TEMPLATE",
    policy_revision="reviewed-template-v1",
    access_token=trusted_google_access_token_provider,
    required_filters=("piAndJailbreakFilterResult",),
)
cloud_guard = GuardPipeline([armor], remote_destinations=[armor.destination],
                           remote_classifications=["public", "internal"])
```

宿主必须明确批准检测目的地和可发送的数据分类。资源分类来自可信配置，缺省 internal。远程扫描本身是数据披露：各 guard 检查提交文本，本地 guard 排在前面不等于先脱敏再远程发送；有此要求时应单独执行本地清洗。

必需 filter 键需匹配已审查模板。部分执行、失败、跳过或缺少必需结果均阻止。当前只支持文本/JSON，不支持多模态或采用服务端变换后的输出。远程模板变化时更新 policy_revision；可变模板名称不是配置未被修改的密码学证明。请求使用模板所在 [区域端点](https://docs.cloud.google.com/model-armor/data-residency)，禁止重定向并限制 HTTP 超时/响应大小。真实凭据、区域行为和检测效果需另行验收。

## JWT 身份与策略更新

`JWTAuthenticator` 使用管理员提供的公钥 JWKS，校验固定 issuer/audience、明确的非对称算法、过期时间、有效期、subject、token ID 和客户端/工作负载绑定。它不是浏览器登录系统，不跟随 token 指定的密钥 URL；token 自称的角色/租户不能授予权限。

```python
from abloex.plugins.identity import JWTAuthenticator
from abloex.adapters.http import create_app
identity = JWTAuthenticator(
    issuer="https://idp.example", audience="abloex", jwks=trusted_jwks,
    bindings={("employee-123", "commerce-client"): "owner"},
    policy_provider=lambda: service.policy, store=service.store,
)
app = create_app(service, authenticator=identity)
# 仅限可信管理操作：
# identity.replace_keys(new_verified_jwks)
# identity.revoke(token_jti, expires=token_expiry)
```

Token 缺省最长 900 秒。密钥轮换必须通过固定 IdP 的可信管理渠道，新旧密钥重叠由管理员决定。持久撤销会拒绝之后的认证，不会取消已准入操作。不包含自动刷新 JWKS、目录同步或撤销记录清理。部署时应启用 TLS 和入口限制。

`PolicyRegistry(store, tenant_id).publish(document, expected_revision=N, actor=admin_id)` 验证并原子激活不可变快照。初始 revision 为 0，竞争发布中的旧 revision 会失败。调用管理 SDK 前必须认证管理员；所有实例配置 `AbloEx(..., policy_registry=registry)`。状态变更在准入事务内读取当前快照，旧审批/许可变为过时，已派发效果可能继续完成。仅使用文件配置时需要协调重启。各实例须保持连接器、guard 和签名密钥配置一致。

## 数据披露与记忆

除工具权限外，DataExport 还要求已注册的发送者、接收者、目的地和字段列表。例如向完整 TOML 策略追加：

```toml
[[disclosures]]
id = "finance-report"
resource_id = "order:1001"
sender_id = "owner"
recipient_id = "reviewer"
destination = "finance"
fields = ["balance"]
```

双方都需拥有项目访问权。字段是精确的顶层标量，嵌套数据需独立注册资源。加载器绑定 tenant/project/resource，目的地绑定允许的分类和可信 `send(recipient_alias, data, operation_id)`。传输函数需把别名映射到已验证账户，拒绝调用者控制 URL/重定向，并处理幂等。回执不含正文；不确定送达不会自动重试或宣称成功。

MemoryWrite 保存带版本的结构化键值：首次 expected_version=None，更新需当前版本。MemoryRead 还需要接收者为调用者自身、目的地为 memory.read 的 disclosure；缓存读取也复检。对外动作视图隐藏记忆写入正文，但 DB 仍保存原始内容和参数，需保护存储、备份和管理员权限。这不是向量数据库/RAG ACL 集成。

## 存储、恢复与独立审计

可选 `PostgresStore(dsn, schema="abloex")`，保护 DSN，远程数据库使用证书验证的 TLS。框架写入使用 schema 范围的事务咨询锁，SQLite 仍为本地缺省。不包含自动迁移、HA 部署或 worker 调度器。

`service.reconcile_execution(task_owner, action_id)` 通过租约取得不确定执行的只读下游证据，不会重新执行或返还预算。无证据就保持不确定；实现需容忍租约过期后的重复查询。

`AuditExporter(store, sink).flush()` 至少一次投递已提交 outbox。sink 必须持久保存后返回并按 event_id 去重，重试、保留和全局顺序由运维管理。把 `create_checkpoint(service, principal, task_id)` 的最新结果独立归档，通过 verify_checkpoint 对照。这能发现已锚定前缀的改写/删除，不证明最新锚点之后的完整性，也不抵御签名者与档案同时被攻破。

## OpenTelemetry 与可疑行为

安装 `.[otel]`，运行 `python -m demos.security_pipeline --otel`，可通过真实 SDK 在控制台查看 trace/log，无网络导出。已有 SDK 宿主可这样接入：

```python
from abloex.observability import SuspiciousActivityPlugin
from abloex.plugins.opentelemetry import OpenTelemetryPlugin
plugin = OpenTelemetryPlugin(tracer_provider=traces, meter_provider=metrics,
                             logger_provider=logs)
# AbloEx(..., plugins=[SuspiciousActivityPlugin(), plugin])
```

traces、metrics、logs 是宿主创建并配置已批准 exporter 的 SDK provider，不会仅凭环境变量自动生成。OTLP 请指定可信端点并配置 [标准 Python SDK exporter](https://opentelemetry.io/docs/languages/python/instrumentation/)。示例 [Collector 配置](../demos/security_pipeline/collector.yaml) 仅供本地使用，容器监听和 TLS/认证需按部署调整。

| 信号 | 用途 |
| --- | --- |
| abloex.<operation> span | 跟踪受控生命周期调用 |
| abloex.security.events counter | 按事件、操作、结果计数 |
| abloex.operation.duration histogram | 操作耗时，秒 |
| SECURITY_ALERT log | 重放、篡改、自审批、内容/披露阻止、重复拒绝 |
| OUTPUT_WITHHELD log | 内容不可披露，业务效果可能已成功 |

缺省可疑行为阈值为 60 秒内 5 次拒绝，每进程最多 1,000 个身份窗口。跨实例关联交给监控后端，重启清空本地窗口。告警不审批、不撤销凭据，也不把外部 span 作为授权依据。

插件附带原因码和假名化身份哈希，不附带原始提示词、参数、令牌、结果或异常消息。哈希仍可关联，需要检查保留策略和其他宿主埋点。指标标签不含身份/任务/资源 ID。同步插件失败计入 service.observers.failures，异步导出失败需监控 SDK。插件代码可信但慢插件仍会增加延迟，应使用有界队列/超时。遥测会采样或丢弃，不能代替独立审计档案；拒绝请求产生监控元数据，不是已提交任务状态变更。
