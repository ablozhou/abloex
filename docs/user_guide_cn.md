<p align="center">
  <img src="imgs/abloex.png" alt="AbloEx" width="96">
</p>

# AbloEx 用户指南

[English](user_guide.md) | [简体中文](user_guide_cn.md) · [首页](../README_CN.md) · [配置参考](configuration_cn.md)

适用于当前仓库实现。本指南面向企业多 Agent 应用开发者与平台安全团队，深入介绍如何使用 AbloEx 解决自主 Agent 生产落地中的核心安全痛点：谁能执行、影响何种资源、能否向下委托、何时强制人类审批、累计预算如何原子锁定，以及执行结果如何不可篡改对账。

---

## 1. 解决生产痛点：为什么自主多 Agent 系统需要 AbloEx？

在大模型（LLM）驱动的多 Agent 系统中，直接将企业生产凭据（数据库连接串、支付 API Key、云控制台权限）交给自主 Agent 是极其危险的。传统应用防护措施（如 API 网关、WAF 或提示词系统设限）在面对自主规划的 Agent 时暴露出严重的结构性缺陷：

1. **混淆代理越权（Confused Deputy）**：
   - *痛点*：外部输入（如工单、客户邮件、网页抓取）可能包含恶意间接提示词注入（Prompt Injection），操纵原本负责内部办公或客服的 Agent 横向穿透网络，调用核心数据库或私钥签名工具。
   - *AbloEx 解决*：内核将身份强绑定到不可变的四元组 `Principal`。无论 Agent 如何被诱导，缺乏对应 `project_ids` 授权的操作在内核准入层直接被 `POLICY_DENIED` 拦截。
2. **化整为零的“蚂蚁搬家攻击”（Smurfing / Salami Slicing）**：
   - *痛点*：传统风控单笔额度检查（如单笔 > 1000 元需审批）会被恶意 Agent 轻易规避。Agent 将大额操作拆分为 5000 笔 999 元的小额调用，短时间内排空资金池。
   - *AbloEx 解决*：**全祖先累计预算原子锁（`max_units` 与 `max_calls`）**。配额治理覆盖整棵委托子树生命周期，所有分叉子 Agent 的消耗实时汇聚扣减，累计超额立即触发 `BUDGET_EXCEEDED` 阻断。
3. **高并发竞争穿透（TOCTOU 漏洞）**：
   - *痛点*：异步流水线中的 Agent 瞬间并发打出上千笔调用，利用传统数据库“先查后改”的时差穿透预算。
   - *AbloEx 解决*：内核将配额校验与扣减纳入严格排他的数据库行级事务，原子性保证并发安全。
4. **审批流程自导自演（Self-Approval）**：
   - *痛点*：恶意 Agent 篡改审批回调标记或直接调用审批接口批准自己提议的高危动作。
   - *AbloEx 解决*：**内核级反自我审批机制**。非人类 Agent 身份调用审批接口被硬编码物理拒绝（`REVIEWER_REQUIRED`），强制必须由独立人类主管在经认证的控制台完成签名核准。
5. **重试导致的凭据重放与双花（Permit Replay）**：
   - *痛点*：下游网络超时触发盲目重试，已获批准的合法凭据被多次提交执行，导致资金双花或重复发货。
   - *AbloEx 解决*：**单次消费 Ed25519 签名许可锁**。状态机在外部调用前即原子推进至 `DISPATCHED`，重复提交命中幂等缓存或直接报警 `PERMIT_REPLAY`。
6. **执行环境逃逸与宿主机越狱（Execution Jailbreak & Host Compromise）**：
   - *痛点*：当 Agent 具备生成并执行 Python、Bash、Node 或 SQL 脚本能力时，提示词注入诱导恶意代码突破应用边界，发起内网端口扫描、探测云元数据（如 `169.254.169.254`）、读取宿主机机密凭据，甚至利用特权容器配置实施容器逃逸并接管整个宿主机。
   - *AbloEx 解决*：**双轨受控沙盒与轻量 MicroVM 硬件隔离**。不可信代码从主进程完全剥离：`DockerRunner` 强制物理断网（`network_disabled=True`）、禁止任何宿主机目录挂载与套接字访问、锁定只读不可变镜像哈希；对高危环境进一步采用 `MicroVMRunner`（Kata Containers / gVisor），提供独立 Guest Kernel 硬件级虚拟化隔离，并强制校验 `RuntimeQualification` 资质防伪令牌，杜绝逃逸与侧信道渗透。
7. **合规审计黑盒与事后抵赖（Compliance Audit Black Hole）**：
   - *痛点*：传统应用日志为纯文本或易被修改的 JSONL，特权管理员可任意删改，事后无法厘清因果，无法满足 SOX、SOC2 及金融合规审计标准。
   - *AbloEx 解决*：**事务内单向哈希链（Hash-Chained Audit Trail）** 与外部 Ed25519 签名检查点锚定（WORM 存储），提供数学级不可篡改、不可抵赖的因果事件证明。

---

## 2. 核心实体与权限治理模型

AbloEx 采用多层次收敛的零信任授权模型：

```mermaid
flowchart TD
    T[租户 Tenant] --> D[业务域 Domain]
    D --> P[项目 Project]
    P --> R[受控资源 Resource]
    U[人类用户或服务账户] --> G[用户组 Group]
    G --> B[基于作用域的角色绑定 Binding]
    U --> B
    B --> A[作用域内允许动作集]
    W[工作负载权限天花板 Workload] --> E[有效业务权限 Effective]
    A --> E
    R --> E
    E --> K[任务树及全祖先委托配额 Grant Lineage]
    K --> S[当前策略规则与人类审批条件 Policy]
    S --> X[单次 Ed25519 许可与受控执行 Permit]
```

- **租户（Tenant）**：系统最外层物理隔离边界，一个配置快照管理一个独立租户。
- **业务域（Domain）**：组织关联业务的逻辑域（如 `commerce` 商业域、`research` 研发域）。
- **项目（Project）**：资源归属与任务隔离的最小管理单元（如 `demo` 售后退款项目、`lab` 实验项目）。
- **用户（User）与用户组（Group）**：人类主体（`kind = "human"`）或服务账户。组是用户的扁平集合（如 `refund-reviewers` 审批组），入组本身不直接授予权限，必须通过绑定生效。
- **工作负载（Workload）**：已注册的运行物理形态（人类 CLI、自主 Agent 进程或后台服务）。工作负载定义了该类型容器/进程能够执行的动作白名单与精确工具/资源权限天花板（Workload Capability Ceiling）。
- **身份（Identity）**：`User + Workload + 可选 Agent ID` 的权威组合。由可信认证层解析颁发，**绝对不信任大模型自报的身份声明**。
- **受控资源（Resource）**：具备强类型和不可变属性的受控业务对象（如 `order:1001`）。
- **策略（Policy）**：标准 TOML 配置中定义的动作准入规则、触发人类审批的条件阈值、单次最大配额与显式拒绝规则。

有效权限是：**作用域角色 ∩ 工作负载天花板 ∩ 资源策略 ∩ 全祖先委托链配额**。显式拒绝优先，任何越界行为均被直接阻断。

---

## 3. 快速安装与环境诊断

确保环境为 Python 3.11+。从仓库根目录执行以下步骤：

```powershell
# 1. 创建并激活虚拟环境 (Windows PowerShell)
python -m venv .venv

# 2. 安装基础依赖
.\.venv\Scripts\python.exe -m pip install -e .

# 3. 运行环境诊断自检
.\.venv\Scripts\python.exe -m abloex doctor

# 4. 校验标准 TOML 策略文件语法与实体引用完整性
.\.venv\Scripts\python.exe -m abloex policy validate config/enterprise.toml

# 5. 离线合规评估与决策预演 (模拟退款申请，预期返回 REQUIRE_APPROVAL)
.\.venv\Scripts\python.exe -m abloex policy explain config/enterprise.toml --request config/refund-request.toml
```

*(Linux / macOS 用户请将执行路径替换为 `./.venv/bin/python`)*。

`doctor` 命令将核验当前 Python 运行时环境、标准库 `tomllib` 支持、加密算法库 `cryptography` 可用性及状态目录访问权限。

---

## 4. 企业级开发实战指南

### 实战 1：防混淆代理与横向越权（跨项目隔离）

在多 Agent 协同体系中，办公自动化 Agent 绝不能跨界访问生产清结算项目。

在 [config/enterprise.toml](../config/enterprise.toml) 中，办公开发者被严格限制在 `commerce` 域或 `demo` 项目内：

```python
from abloex import Permission, SecurityError
from demos.business.app import create_demo_service

# 初始化治理服务，加载企业 TOML 策略
service, people = create_demo_service(".abloex_data/guide_demo", policy_path="config/enterprise.toml")
alice_owner = people["owner"]

# 尝试对非本项目的资源发起操作
malicious_permission = Permission("infra.reboot", "server:production-vault")
try:
    # 策略引擎立即识别出 alice 没有该项目权限，物理拒绝创建任务
    service.create_task(alice_owner, "production", "Malicious Pivot", [malicious_permission])
except SecurityError as e:
    print(f"安全拦截成功: {e}")  # 捕获 POLICY_DENIED
```

### 实战 2：委托权限衰减与累计预算锁（防小额偷逃）

当主管 Agent（Alice）向工作 Agent（Reader/Executor）委托任务时，子任务的权限与预算只能单调递减：

```python
# 1. 主管创建主任务，赋予 1000 额度预算与最多 2 次调用
read_perm = Permission("orders.read", "order:1001")
refund_perm = Permission("orders.refund", "order:1001")
task = service.create_task(
    alice_owner, "demo", "Order Processing", 
    [read_perm, refund_perm], 
    max_calls=2, max_units=1000
)

# 2. 委托给只读 Agent (Reader)
# 衰减契约：仅委托 orders.read，调用次数限制为 1，预算限制为 0
grant_reader = service.delegate(
    alice_owner, task["grant_id"], people["reader"],
    [read_perm], max_calls=1, max_units=0
)

# 3. 若 Reader 试图使用 orders.refund，或调用 2 次，均会被底层内核强制阻断
```

### 实战 3：独立合规审批与反自我审批（Human-in-the-Loop）

高危业务操作（如出金、退款）必须经过独立合规审查：

```python
# 1. 执行 Agent 提议一笔 500 元退款动作
action = service.propose(
    people["executor"], task["task_id"], task["grant_id"],
    "orders.refund", "order:1001", {"amount": 500},
    expected_version=1, idempotency_key="refund-tx-001"
)

# 2. 尝试未经审批直接执行 -> 立即被内核挂起
try:
    service.execute(people["executor"], action["action_id"])
except SecurityError as e:
    print(e)  # 抛出 APPROVAL_REQUIRED

# 3. 恶意 Agent 试图调用审批接口自我批准 -> 内核硬编码阻断
try:
    service.decide_approval(people["executor"], action["approval"]["id"], approve=True, expected_version=1)
except SecurityError as e:
    print(e)  # 抛出 REVIEWER_REQUIRED (非人类 Agent 严禁审批)

# 4. 正确流程：由独立合规审核员 (Bob) 在控制台核准
service.decide_approval(people["reviewer"], action["approval"]["id"], approve=True, expected_version=1)

# 5. 核准后执行成功，输出经过递归脱敏
result = service.execute(people["executor"], action["action_id"])
print("退款成功:", result)
```

### 实战 4：安全业务连接器开发与下游幂等对账

业务工具必须实现标准的连接器契约并保证幂等性：

```python
from abloex.connectors import Connector, ExecutionContext, NoEffectError

class SecurePaymentConnector(Connector):
    tool = "orders.refund"
    version = "1.0.0"

    def validate(self, arguments: dict) -> None:
        if "amount" not in arguments or arguments["amount"] <= 0:
            raise ValueError("Amount must be a positive integer")

    def cost(self, arguments: dict) -> int:
        # 返回本次动作消耗的业务配额单位（与 max_units 严格对应）
        return int(arguments["amount"])

    def execute(self, context: ExecutionContext, arguments: dict) -> dict:
        # 利用 context.operation_id 传递给下游第三方网关作为幂等凭据
        # 严格校验 context.expected_version 防止并发修改冲突
        return {
            "order_id": context.resource,
            "refunded": arguments["amount"],
            "status": "SUCCEEDED"
        }
```

---

## 5. 多协议生态接入（HTTP Gateway, MCP, LangGraph, ADK）

AbloEx 提供了通用无感知的控制面适配器，让不同语言和编排框架的 Agent 能零成本接入治理：

### 5.1 HTTP REST 安全网关（支持 Go / Rust / Node.js）
为非 Python 语言 Agent 提供基于 Bearer Token 的治理端点：
```bash
# 启动本地安全网关服务 (监听 127.0.0.1:8080)
python -m demos.http_gateway

# 运行自动化多角色测试客户端验证端到端调用流
python -m demos.http_gateway --client
```
详细配置与鉴权说明见 [HTTP 安全网关说明](../demos/http_gateway/README_CN.md)。

### 5.2 Model Context Protocol (MCP) 标准接入
将 AbloEx 治理内核封装为符合 Anthropic MCP 协议的受控工具服务：
```python
from abloex.adapters.mcp import create_stdio_server

# 将治理服务绑定到指定 Agent 身份并以 stdio 协议启动
server = create_stdio_server(service, people["executor"])
# server.run_stdio()
```

### 5.3 LangGraph 与 Google ADK 编排接入
在状态图中无缝插入中断与审批节点，以及接入 Google Model Armor 内容安全过滤器。详细配置代码见 [生态集成与可观测性指南](security_integrations_cn.md)。

---

## 6. 受控代码执行沙盒与硬件级隔离（Docker 与 MicroVM）

在许多自主 Agent 应用中，除了调用预定义的结构化 API 外，Agent 还经常需要动态生成并执行代码（如数据清洗、复杂统计、自动化脚本与补丁验证）。如果将这些代码直接在 Agent 宿主宿主进程或开发容器中以 `eval()` 或 `subprocess.run()` 运行，一旦遭遇间接提示词注入，将导致灾难性的宿主机沦陷。

AbloEx 在控制面后置了物理隔离的受控执行沙盒机制（`abloex.runners`），通过双轨架构实现最低资源消耗与最高安全等级的结合：

### 6.1 瞬态最小特权容器沙盒（DockerRunner / `sandbox.exec`）

针对日常常规代码执行与脚本分析任务，`DockerRunner` 实现了严格的瞬态沙盒生命周期管理：

- **物理网络断开（Air-Gapped Isolation）**：容器创建时强制设置 `network_disabled = True`，在物理网络层阻断一切外部通信，彻底杜绝数据反向渗漏（Data Exfiltration）、内网横向探测或反弹 Shell 攻击。
- **零宿主机卷挂载（Zero Host Bind Mounts）**：严禁向容器内部挂载任何宿主机目录或特权套接字（如 `/var/run/docker.sock`），杜绝利用挂载提权与覆盖系统文件。
- **不可变镜像哈希锁定（Immutable Digest Pinning）**：只允许使用经过签名、带精确 SHA-256 Digest 的受信任基础镜像（如 `python:3.11-slim@sha256:...`），防止镜像投毒。
- **瞬态即毁与最低资源配额**：为容器分配严格的最低 CPU 配额与内存上限，设置毫秒级执行超时，执行完成或超时即刻被系统强制销毁，不留任何持久化状态。

### 6.2 硬件级虚拟化轻量沙盒（MicroVMRunner / `sandbox.microvm`）

对于多租户高危计算、未经验证的第三方二进制或敏感金融代码执行场景，AbloEx 提供了基于 Kata Containers 或 gVisor 的硬件级微虚机隔离：

- **独立 Guest Kernel 隔离**：不同于共享宿主内核的传统容器，MicroVM 为每次执行分配独立的 Guest 内核与轻量虚拟化环境，从根本上阻断系统调用（Syscall）逃逸漏洞与共享内核提权。
- **资质防伪令牌（Runtime Qualification Token）**：在分发任务前，控制面必须验证执行主机的硬件虚拟化能力（VT-x / AMD-V），并颁发具有防伪签名与时间窗口的 `RuntimeQualification` 凭证，未通过资质审查的执行器无法承接高危代码任务。
- **递归输出脱敏（Output Redaction）**：无论沙盒内部代码执行产生何种 `stdout` 或 `stderr`，在回传给 Agent 业务上下文之前，必须经由 `Redactor` 引擎将凭据与敏感字段递归擦除为 `[REDACTED]`。

---

## 7. 结构化安全日志与不可篡改审计链（SIEM 与 WORM 存证）

AbloEx 针对企业合规（SOC 2、SOX、ISO 27001）提供了全方位的安全审计与日志追踪能力：

### 7.1 结构化 JSON 安全日志配置（SIEM 采集）

通过 `abloex.security_logger` 模块，系统生成符合企业 SIEM（如 Splunk、Datadog、Elasticsearch）摄取标准的单行 JSON 日志：

```python
import logging
from abloex.security_logger import configure_security_logging

# 配置结构化安全日志输出至文件或标准输出
logger = configure_security_logging(
    level=logging.INFO,
    log_file="security_events.log",
)
```

每条安全日志包含标准的时间戳、严重级别、`security_event` 标识与经过递归脱敏后的上下文元数据，任何潜在的敏感凭据（如私钥、API Key）均自动擦除为 `[REDACTED]`。

### 7.2 任务级 SHA-256 Merkle 审计链回溯

AbloEx 内核在数据库事务中以单向哈希链（Hash-Chained Audit Trail）原子记录任务生命周期中的所有事件：

```python
# 查询指定任务的完整审计记录
events = service.audit(principal, task_id)

for event in events:
    print(f"[{event['sequence']}] {event['kind']}: prev_hash={event['prev_hash']} -> hash={event['record_hash']}")
```

每个事件的内容格式化为 `prev_hash:event_id:timestamp:task_id:principal:kind:metadata` 并计算 SHA-256 哈希。任何对历史事件的后向篡改或插入，都将导致整条链失效并触发 `AUDIT_CHAIN_INVALID`。

### 7.3 外部密码学检查点锚定（WORM 介质防篡改）

为了防止特权数据库管理员修改审计数据库，AbloEx 支持将审计链状态生成密码学签名的检查点（Checkpoint Token），并锚定在外部不可变存储（WORM）中：

```python
from abloex.audit_export import create_checkpoint, verify_checkpoint

# 1. 为指定任务的当前审计状态生成 Ed25519 签名检查点 Token
checkpoint_token = create_checkpoint(service, principal, task_id)
# 将 checkpoint_token 存储到独立于数据库的外部日志归档或安全对象存储中

# 2. 独立安全审计员离线核验证实审计历史未被截断或篡改
verification = verify_checkpoint(service, principal, task_id, checkpoint_token)
assert verification["valid"] is True
```

### 7.4 事务安全 Outbox 投递引擎（At-Least-Once Delivery）

通过 `AuditExporter`，AbloEx 采用可靠的 Outbox 事务模式将安全审计事件推送至外部审计接收汇聚服务（Sink）：

```python
from abloex.audit_export import AuditExporter

def enterprise_siem_sink(event_payload: dict):
    # 发送至企业安全运营中心 (SOC) / Kafka / SIEM
    pass

exporter = AuditExporter(store, enterprise_siem_sink, lease_seconds=60)
# 定期或由工作进程调度执行刷新投递
result = exporter.flush(limit=100)
print(f"已可靠投递 {result['delivered']} 条安全审计事件")
```

---

## 8. 常见安全拦截代码与排错字典

| 拦截错误码 | 核心原因分析 | 标准处理与排查方案 |
| :--- | :--- | :--- |
| `POLICY_DENIED` | 当前主体角色或项目作用域无权操作该资源 | 检查主体绑定的 `project_ids`、角色动作集及工作负载上限 |
| `EXPLICIT_DENY` | 命中策略中的显式 `effect = "deny"` 规则 | 显式拒绝拥有最高优先级，检查资源属性是否处于冻结或受限状态 |
| `BUDGET_EXCEEDED` | 委托子树累计调用的 `max_units` 或 `max_calls` 超限 | 检查是否遭遇高频微额调用（Smurfing）或任务总预算配置过紧 |
| `REVIEWER_REQUIRED` | 非人类 Agent 试图调用审批接口 | 审批接口只能由 `kind = "human"` 的合法审查员主体签署 |
| `APPROVAL_REQUIRED` | 高危动作尚未获得合规人员批准 | 引导流程进入审批挂起阶段，等待合格审查员审核通过后再调度 |
| `APPROVAL_STALE` | 审批通过后策略发生变更或超出有效窗口 | 策略快照变更或超时会导致待消费许可作废，需重新提交核准 |
| `PERMIT_REPLAY` | 重复提交已经消费过或过期的 Ed25519 许可 | 检查下游是否发生无意义重试，依赖内核自带的幂等缓存获取结果 |
| `PRIVILEGE_ESCALATION` | 子 Agent 试图获取超出父级权限范围的委托 | 遵守单调衰减契约，子级权限集必须是父级授权的真子集 |
| `IDEMPOTENCY_CONFLICT` | 相同任务和幂等键提交了不同的操作参数 | 严格遵循幂等语义，变更参数必须重新生成唯一的幂等标识 |
