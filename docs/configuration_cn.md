# 授权配置参考

[English](configuration.md) | [简体中文](configuration_cn.md) · [用户指南](user_guide_cn.md)

预置模板使用支持注释的 TOML，便于维护。也支持严格 JSON，两种格式采用相同 schema 和授权规则。

可直接参考预置模板：
- **企业策略模板**：[`config/enterprise.toml`](../config/enterprise.toml)
- **个人轻量工作区**：[`config/personal.toml`](../config/personal.toml)
- **动作合规评估请求**：[`config/refund-request.toml`](../config/refund-request.toml)

## 验证与合规预演命令

使用虚拟环境中的 Python 执行：

```bash
# 1. 验证策略语法与内部实体引用一致性
python -m abloex policy validate config/enterprise.toml

# 2. 离线合规评估与决策预演 (不产生实际物理副作用)
python -m abloex policy explain config/enterprise.toml --request config/refund-request.toml

# 3. 输出配置的 JSON Schema 供编辑器集成
python -m abloex policy schema
```

`validate` 输出 `valid: true` 和策略版本哈希；校验和预演成功返回退出码 0，格式错误或实体引用缺失返回退出码 2。预演得到 `DENY` 或 `REQUIRE_APPROVAL` 仍表示评估成功，退出码也是 0；必须检查 `outcome`，不能把退出码当作执行许可。

文件必须是 UTF-8 编码，最大限制 1 MiB。重复键、非有限数值（NaN/Infinity）、未知字段、错误类型、重复实体 ID 和悬空引用会被严格拦截。

## TOML 语法片段

此片段不是完整配置；可运行模板见 config/enterprise.toml。

```toml
schema_version = 1
tenant_id = "local"

# 1. 业务域与项目隔离
[[domains]]
  id = "commerce"

[[projects]]
  id = "demo"
  domain_id = "commerce"

# 2. 用户主体定义
[[users]]
  id = "alice"
  kind = "human"

[[users]]
  id = "bob"
  kind = "human"

# 3. 独立审批用户组
[[groups]]
  id = "refund-reviewers"
  members = ["bob"]

# 4. 工作负载定义 (Human CLI vs Autonomous Agent)
[[workloads]]
  id = "cli"
  kind = "human"
  actions = ["tasks.create", "tasks.delegate", "orders.read", "orders.refund"]

[[workloads]]
  id = "agent-worker"
  kind = "agent"
  actions = ["orders.refund"]
  permissions = [{ tool = "orders.refund", resource = "order:1001" }]
```

## 顶层对象

| 字段 | 含义 |
| --- | --- |
| `schema_version` | 必填整数 `1` |
| `tenant_id` | 必填租户 ID；一个快照一个租户 |
| `domains` | `[{"id":"commerce"}]`，扁平业务域 |
| `projects` | `[{"id":"demo","domain_id":"commerce"}]` |
| `users` | `{id, kind?, enabled?, attributes?}`；kind 默认 human，也支持 service；enabled 默认 true |
| `groups` | `{id, members:[user_id]}`，可省略，默认空数组，不支持嵌套组 |
| `workloads` | `{id, kind, actions, permissions?, attributes?}`；kind 为 human、agent 或 service |
| `identities` | `{id, user_id, workload_id, agent_id?, attributes?}`；id 是可信适配器使用的身份别名 |
| `roles` | `{id, actions:[action_id]}` |
| `bindings` | `{id, subject:{kind,id}, role_id, scope:{kind,id}}` |
| `resources` | `{id, project_id, type, attributes?}` |
| `policies` | 下文的资源动作规则 |
| `rule_engine` | 可选全局规则引擎：`"native"`（默认）、`"cel"`、`"cedar"`、`"rego"` 或 `"opa"` |
| `rule_policies` | 可选内联外部策略文本字典（键为规则 ID，用于 Cedar / Rego 策略包），参与策略版本摘要 |
| `environment_attributes` | 可选可信环境属性字典（供 ABAC 规则读取，如 `region = "us-east"`） |
| `limits` | 可选全局限制，见下文 |
| `disclosures` | 可选发送者/接收者/目的地/字段规则，缺省空列表拒绝披露 |

除 groups 和 disclosures 外，其余实体集合必填；可为空，空集合不授予权限。ID 为不含控制字符的非空字符串，最多 256 字符；同一集合内 ID 唯一，资源 ID 在整个租户快照内唯一。工具/资源精确匹配且区分大小写，`*` 没有通配语义。

身份指纹由租户/用户/工作负载/Agent 组成，不包含别名、角色或组；重复指纹会被拒绝。Agent 工作负载必须有 agent_id，human/service 工作负载禁止 agent_id。Human 工作负载必须绑定人类用户。Service 工作负载可以代表已注册人类或服务账户，但不能提供人类审批。禁用用户后，其身份不能解析或行使权限。

在 `ConfiguredPolicy` 下，`Principal.roles` 和 `Principal.project_ids` 只是兼容性元数据，不是授权来源；应调用当前作用域检查。旧 Python `Policy` 仍然信任这些字段。

## 角色、组和作用域

```json
{
  "id": "commerce-operators",
  "subject": {"kind":"group","id":"operators"},
  "role_id": "operator",
  "scope": {"kind":"domain","id":"commerce"}
}
```

subject.kind 为 user/group；scope.kind 为 tenant/domain/project，ID 必须在同一快照中存在。租户绑定覆盖该租户所有项目；域绑定覆盖该域项目；项目绑定只覆盖单个项目。组成员关系本身不是角色；角色名称不暗含任何特权，权限由其 actions 明确决定。

框架控制动作：

| 动作 | 含义 |
| --- | --- |
| `tasks.create` | 创建任务并申请根授权，仍需通过业务权限检查 |
| `tasks.delegate` | 委托持有的授权，仍受父级约束和目标当前权限限制 |
| `tasks.read` | 查看项目内任务、动作详情、结果和审计事件 |
| `tasks.review` | 查看项目任务并决定审批，仍需人类身份、本人审批限制和要求的组 |

作用域角色和工作负载 actions 必须同时包含该控制动作。任务所有者/有效委托持有人在仍有当前项目成员资格时，可以通过任务关系查看自己的任务。取消和撤销是关系检查，不是单独可配置的控制动作。当前没有管理、通配管理员或审计专用动作。下文 policy 规则约束连接器动作，不作用于这四个控制动作。

对于 `orders.refund` 等连接器动作，用户作用域角色和工作负载 actions 必须同时包含它，且工作负载 permissions 必须包含精确工具/资源组合：

```json
{
  "id": "agent-worker",
  "kind": "agent",
  "actions": ["orders.refund"],
  "permissions": [{"tool":"orders.refund","resource":"order:1001"}]
}
```

即使代表 operator 用户，这个工作负载也不能创建任务、读取其他订单、审批或再委托；单独增加用户角色不会突破工作负载权限上限。

## 资源

```json
{
  "id": "order:1001",
  "project_id": "demo",
  "type": "order",
  "attributes": {"environment":"demo","status":"active","currency":"USD"}
}
```

所属域从项目推导。attributes 默认为空对象，仅支持字符串、整数和布尔值，来源必须是可信管理员/后端，不能由 Agent 请求提供。不进行隐式继承或属性合并。

资源注册表属于当前策略快照。动态业务属性需要更新可信配置，或由连接器在实际产生副作用前检查。框架不会自动查询外部资源目录，静态 `status=active` 不能代替当前业务状态/版本校验。

## 资源策略规则

```json
{
  "id": "review-refunds",
  "effect": "allow",
  "actions": ["orders.refund"],
  "scope": {"kind":"project","id":"demo"},
  "resource_type": "order",
  "resource_attributes": {"environment":"demo"},
  "max_units": 1000,
  "approval_required": true,
  "approval_group": "refund-reviewers"
}
```

| 字段 | 默认值与含义 |
| --- | --- |
| id、effect、actions、scope | 必填；effect 为 allow/deny；actions 为非空精确连接器动作数组 |
| roles | `[]`，不额外筛选角色；非空时至少匹配一个当前作用域角色 |
| `resource_ids` | `[]`，选择符合其他条件的所有已注册资源；非空时精确匹配列出的 ID |
| `resource_type` | `null`，不限类型；否则精确匹配 |
| `principal_attributes` | `{}`，可信主体元数据（合并 `User` < `Workload` < `Identity` 属性）的精确相等条件 |
| `resource_attributes` | `{}`，可信资源元数据的精确相等条件 |
| `argument_equals` | `{}`，连接器验证后顶层参数的精确相等条件 |
| `condition` | `null`，可选 ABAC 规则表达式或策略查询（配合 `rule_engine` 或 `condition_engine` 使用） |
| `condition_engine` | `null`，可选单条规则覆盖引擎：`"cel"`、`"cedar"`、`"rego"` 或 `"opa"` |
| `max_units` | `0`，单次动作最大成本；非零成本必须显式设置 |
| required_capabilities | `[]`，可信连接器/后端必须声明全部所列能力 |
| approval_required | `false`，为 true 时要求合格人类审批 |
| approval_group | `null`；设置时必须引用已存在的组，且 approval_required=true |

先按作用域、动作、角色、资源 ID 和类型筛选相关规则。相关规则的主体属性/资源属性/参数条件引用了缺失键时，**整个动作被拒绝**，返回 `POLICY_ATTRIBUTE_MISSING`，即使另有允许规则。键存在但值不匹配时，该规则不命中。比较严格区分类型：true、1、"1" 不同。若配置了 `condition`，则在进程内同步调用对应三大云规则引擎（Google CEL、AWS Cedar 或 Microsoft Regorus/OPA Rego）进行确定性四元组 ABAC 求值（包含 `principal`、`resource`、`args`/`units`、`environment`）；若引擎依赖未安装或求值失败，内核严格 Fail-Closed 返回 `RULE_ENGINE_UNAVAILABLE` 或 `RULE_EVALUATION_ERROR`。

### 完整 ABAC + RBAC 示例（Google CEL / AWS Cedar / Microsoft Regorus）

```toml
rule_engine = "cel" # 可选: "native" | "cel" | "cedar" | "rego" | "opa"

[environment_attributes]
  region = "us-east"

[[users]]
  id = "alice"
  [users.attributes]
    department = "finance"
    clearance = 3

[[policies]]
  id = "abac-refund-window"
  effect = "allow"
  actions = ["orders.refund"]
  roles = ["operator"] # 兼容 RBAC 角色过滤
  max_units = 1000
  approval_required = true
  approval_group = "refund-reviewers"
  [policies.scope]
    kind = "project"
    id = "demo"
  [policies.principal_attributes]
    department = "finance"
  condition = "principal.attributes.clearance >= 3 && args.amount <= 500 && environment.region == 'us-east'"
```

任一拒绝规则命中即返回 `EXPLICIT_DENY`；没有允许规则命中则 `POLICY_DENIED`。多条允许规则保守合并：满足每个成本上限、全部后端能力要求，任一规则要求审批就必须审批。审批人必须属于所有命中规则及祖先决策要求的**每一个审批组**。这是一个同时满足组交集的人审批，不是多个人分别审批；交集无人符合时无法批准。拒绝规则不能携带非零额度或执行/审批义务。

后端能力来自可信连接器声明，策略本身不会实现隔离或自动验证运行环境，后端需单独验收。

## 全局限制

| limits 字段 | 默认 | 含义 |
| --- | --- | --- |
| allow_self_approval | false | 允许发起人通过人类身份审批；不使 Agent 有资格审批 |
| max_task_calls | 100 | 单任务可申请的最大根调用预算 |
| max_task_units | 100000 | 单任务最大根成本预算 |
| max_grant_seconds | 3600 | 可申请的最长授权有效期 |
| max_delegation_depth | 3 | 可申请的最大根委托深度，范围 0–32 |
| approval_seconds | 600 | 从审批记录创建开始计算的有效期 |
| permit_seconds | 60 | 未消费执行许可有效期 |

数值必须是整数；单位和深度可以为零，其他必须为正，除深度外上限为 10^12。这些是上限，不会自动替换请求默认值。例如配置 max_delegation_depth=0 时，创建任务也需显式传 delegation_depth=0，因为通常请求默认深度是 2。任务请求默认调用预算 10、单位预算 1000、有效期 3600 秒。

委托的权限、时间、深度和预算只能缩小；子授权执行时原子扣减所有祖先预算。业务成本由可信连接器决定；预演请求没有 max_units 字段，更不能用它覆盖实际成本。订单示例采用货币最小单位，其他连接器的单位不一定表示金额。

## 预演请求与部署

[`config/refund-request.toml`](../config/refund-request.toml)：

```toml
identity = "executor"
project_id = "demo"
tool = "orders.refund"
resource = "order:1001"
units = 500
capabilities = []

[arguments]
  amount = 500
```

identity/project_id/tool/resource 必填；arguments 默认空对象，units 默认 0，capabilities 默认空数组。输出含 preview_only、outcome、reason、policy_version、matched_policies、approval_groups。身份不存在或禁用属于请求错误。预演信任示例给出的 units/capabilities，不加载连接器、持久化任务/委托、已有审批、剩余预算或实时业务状态，因此不能授权执行。

版本是完整校验后配置（包括默认值）的摘要。对象键顺序不影响摘要；数组顺序即使不改变决定语义，也可能改变版本。应用变更需校验后排空/重启所有实例，保持同一快照。文件修改不会自动重载；PolicyRegistry 支持事务化快照发布，见 [安全集成](security_integrations_cn.md)。不提供外部身份自动同步。不要为消除拒绝而退回旧 Policy 模式。

演示网关从 ABLOEX_POLICY_FILE 读取配置。其模拟业务依赖租户 local、项目 demo、order:1001、orders.read/orders.refund 工具，以及 owner/reader/executor/reviewer 四个身份别名。框架本身没有这些命名限制；实际应用应注册自己的身份与连接器，而不是扩大演示网关的权限。

## 数据披露规则

disclosures 可省略，缺省空列表表示不允许受控数据披露；limits 也可省略并采用默认值。disclosures 参与策略版本。身份/资源引用、分类和字段限制见 [安全集成](security_integrations_cn.md)。
