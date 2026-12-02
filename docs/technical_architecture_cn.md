<p align="center">
  <img src="imgs/abloex.png" alt="AbloEx" width="96">
</p>

# AbloEx 技术架构与安全规范

[English](technical_architecture.md) | [简体中文](technical_architecture_cn.md)

适用于当前仓库实现，说明已实现架构行为、安全数学契约与部署方责任。

---

## 1. 架构总览与核心设计哲学

AbloEx 是面向多 Agent 协同与高危业务场景（如自动化财务出金、核心基础设施运维、受控数据处理）的**零信任授权、委托权限衰减、人机审批与受控执行内核**。

在多 Agent 协同应用中，LLM 负责自然语言理解与动作规划，但**模型本身绝对不能成为安全决策的信任源**。AbloEx 将“规划思考”与“权限控制”实施物理剥离：Agent 可以提议动作参数，但谁有权执行、受何种配额限制、是否需要人工核准，完全由 AbloEx 零信任内核基于密码学与不可变策略做出裁决。

```mermaid
flowchart TD
    subgraph 接入面["1. 接入面 (Multi-Framework Adapters)"]
        A1["Python 原生应用 (SDK)"]
        A2["多语言远程 Agent (HTTP Gateway)"]
        A3["工具服务调用 (Model Context Protocol / MCP)"]
        A4["编排框架 (LangGraph / Google ADK)"]
    end

    subgraph 核心治理面["2. 核心治理面 (AbloEx Core Kernel)"]
        B1["身份解析与绑定 (Principal Binding)"]
        B2["策略评估引擎 (ConfiguredPolicy ABAC/RBAC)"]
        B3["委托权限衰减校验 (Monotonic Attenuation)"]
        B4["内容安全门禁 (Content Guards / Model Armor)"]
        B5["独立合规审查 (Human-in-the-Loop Review)"]
        B6["单次消费签名放行 (Ed25519 Permit)"]
    end

    subgraph 存储与审计面["3. 存储与审计面 (Storage & Audit Trail)"]
        C1["强一致性状态机 (SQLite / PostgreSQL)"]
        C2["事务内哈希审计链 (Hash-Chained Audit Events)"]
        C3["事务发件箱与独立签名检查点 (Outbox & Checkpoints)"]
        C4["可观测性与异常告警 (OpenTelemetry / SIEM)"]
    end

    subgraph 执行与受控隔离面["4. 受控执行面 (Controlled Execution Boundary)"]
        D1["可信业务连接器 (Business Connectors)"]
        D2["安全隔离运行器 (Docker / MicroVM / Kata)"]
        D3["输出结果递归脱敏 (Recursive Redaction)"]
        D4["业务下游对账与租约对齐 (Reconciliation)"]
    end

    A1 & A2 & A3 & A4 --> B1
    B1 --> B2 --> B3 --> B4
    B4 -->|需要审批| B5
    B4 -->|免审/已批准| B6
    B5 --> B6
    B2 & B3 & B5 & B6 <--> C1
    C1 --> C2 --> C3
    C1 --> C4
    B6 --> D1 & D2
    D1 & D2 --> D3
    D3 --> C1
    D1 -.-> D4
```

### 1.1 多 Agent 业务生命周期与三面物理隔离架构

在企业真实场景中，多个 Agent 分工协作（主管规划、子任务派发、工具调用、结果汇报）。传统架构与 AbloEx 架构的核心差异在于**是否存在独立的、不可逾越的零信任控制面**：

#### 架构形态 1：传统多 Agent 协同（业务面与数据面混同，控制面缺失）

在未引入 AbloEx 的传统架构中，Agent 既负责业务规划，又直接持有生产环境凭据读写底层系统。业务面与数据面完全混同，一旦遭遇 Prompt Injection 即全盘失守：

```mermaid
flowchart TD
    subgraph TraditionalWorkflow["【传统多 Agent 协同体系】(业务面与数据面混同，控制面缺失)"]
        direction TB
        User(["外部用户输入 / 潜在注入载荷"]) --> LeadAgent("规划主管 Agent (Supervisor)")
        LeadAgent -->|"派发子任务"| WorkerAgent("执行工作 Agent<br/>(持有高危生产凭据)")
        WorkerAgent -->|"直接调用工具 / 执行脚本"| ToolSet["本地工具库 / 脚本环境 (零隔离)"]
        ToolSet -->|"直接读写 / 划转资产"| Production[("企业核心生产系统<br/>银行出金 / 核心库 / 云控制台")]
    end

    subgraph ThreatBox["【致命安全暴露】(缺乏控制面保护)"]
        direction TB
        T1["混淆代理越权 (Prompt Injection 横向穿透)"]
        T2["蚂蚁搬家攻击 (Smurfing 拆单绕过单笔风控)"]
        T3["自导自演自批 (Agent 伪造回调自我审批)"]
        T4["凭据重放攻击 (网络超时重试导致双花)"]
        T5["凭据明文泄露 (日志与报错堆栈外泄私钥)"]
    end

    WorkerAgent -.->|"高危直接暴露"| ThreatBox
    ToolSet -.->|"直接击穿边界"| ThreatBox

    style TraditionalWorkflow fill:none,stroke:#ef4444,stroke-width:2px,stroke-dasharray: 5 5;
    style ThreatBox fill:none,stroke:#dc2626,stroke-width:2px,stroke-dasharray: 4 4;
```

---

#### 架构形态 2：AbloEx 赋能后的企业级架构：三大体系与各环节切面干涉图

引入 AbloEx 后，系统形成三个清晰的边界：**企业现有的多 Agent 业务体系**、**新部署的 AbloEx 零信任控制面**，以及包含**受控连接器与执行沙盒（MicroVM / Docker 硬件隔离）的受控执行面**。通过不同框形（圆角框代表 Agent、矩形框代表安全模块、双边框代表连接器与执行沙盒、圆柱形代表生产系统）与不同箭头样式，直观呈现 AbloEx 在各环节的切面干涉：

```mermaid
flowchart TD
    %% 外部参与者与基础设施
    User(["业务用户 / 外部系统"])
    LLM{{"底层大语言模型 LLM<br/>Claude / GPT / Gemini"}}
    HumanReviewer(["独立人类合规审批员<br/>认证合规控制台"])
    ProdDB[("企业核心生产系统<br/>银行出金 / 核心库 / 云设施")]

    %% 1. 大虚框 1：企业现有多 Agent 业务体系
    subgraph BizPlane["【企业已有 Agent 业务体系】(零业务代码改造)"]
        direction TB
        LeadAgent("主管规划 Agent (Supervisor / Planner)")
        SubAgent1("只读分析 Agent 1 (Reader / Analyst)")
        SubAgent2("执行操作 Agent 2 (Executor / Operator)")
        MCP(["MCP 工具协议层 (Model Context Protocol)"])

        LeadAgent -->|"分解派发任务"| SubAgent1
        LeadAgent -->|"分解派发任务"| SubAgent2
        SubAgent2 -->|"提出工具调用意图"| MCP
    end

    %% 2. 大虚框 2：新部署的 AbloEx 零信任控制面
    subgraph AbloExPlane["【新部署 AbloEx 零信任控制面】(权威安全裁决)"]
        direction TB
        G1["1. 身份与项目作用域准入 (Principal)"]
        G2["2. 委托单调权限衰减 (Grant)"]
        G3["3. 全祖先累计配额行级锁 (Anti-Smurfing)"]
        G4{"4. 策略判定：是否触发高危审批?"}
        G5["5. 单次消费 Ed25519 许可签发"]
        ExecRoute{"调用分发路由"}
        AuditEngine["7. 事务内哈希链审计与日志引擎 (Audit and Security Logger)"]

        G1 ==> G2 ==> G3 ==> G4
        G4 ==>|"常规动作放行"| G5
        G5 ==> ExecRoute
    end

    %% 3. 大虚框 3：受控执行与隔离沙盒面
    subgraph DataPlane["【受控执行与隔离沙盒面】(凭据受控 & 物理沙盒隔离)"]
        direction TB
        Connector[["受控业务连接器 (驻留真实生产 API Key/私钥)"]]
        Sandbox[["受控隔离沙盒 (MicroVM / Docker 硬件级强隔离)"]]
        Redactor["敏感数据递归脱敏引擎 (Recursive Redaction)"]
        AuditDB[("不可篡改审计链存证 (SHA-256 Merkle / WORM)")]
        SIEM(["企业 SIEM / OpenTelemetry / SOC"])
    end

    %% 原生业务数据流 (细实线)
    User -->|"发起业务请求"| LeadAgent
    LeadAgent <-->|"推理思考"| LLM
    SubAgent1 <-->|"数据分析"| LLM
    SubAgent2 <-->|"动作推演"| LLM
    MCP -->|"回填安全结果"| SubAgent2
    SubAgent2 -->|"汇报执行结果"| LeadAgent
    SubAgent1 -->|"汇报分析结论"| LeadAgent
    LeadAgent -->|"交付企业响应"| User

    %% AbloEx 各环节非侵入干涉与切面拦截 (虚线)
    LeadAgent -.->|"干涉 1: 注册 Principal 与根任务"| G1
    SubAgent2 -.->|"干涉 2: 校验委托票据真子集"| G2
    MCP -.->|"干涉 3: 协议层透明重定向拦截 ActionSpec"| G3
    Redactor -.->|"干涉 6: 敏感数据递归脱敏 (Safe Result)"| MCP

    %% 控制面强约束流与生产/沙箱执行 (粗实线)
    G4 ==>|"干涉 4: 高危挂起推审"| HumanReviewer
    HumanReviewer ==>|"独立控制台核准签署"| G5
    ExecRoute ==>|"业务 API / 支付调用"| Connector
    ExecRoute ==>|"代码 / 脚本执行 (sandbox.exec)"| Sandbox
    Connector ==>|"干涉 5: 携带单次许可注入私钥执行"| ProdDB
    ProdDB ==>|"返回生产数据"| Redactor
    Sandbox ==>|"受限物理断网计算 (防逃逸/无宿主挂载)"| Redactor

    %% 审计与安全日志链路 (粗双实线与虚线)
    Redactor ==>|"执行摘要与审计事件"| AuditEngine
    AuditEngine ==>|"干涉 7: 事务内原子记录"| AuditDB
    AuditEngine -.->|"SIEM 结构化日志上报"| SIEM

    %% 区域边界样式
    style BizPlane fill:none,stroke:#2563eb,stroke-width:2px,stroke-dasharray: 5 5;
    style AbloExPlane fill:none,stroke:#16a34a,stroke-width:2px,stroke-dasharray: 5 5;
    style DataPlane fill:none,stroke:#ea580c,stroke-width:2px,stroke-dasharray: 5 5;
```

> **图框样式与箭头语义说明**：
> - **框体形状区分**：
>   - **三大虚框**：蓝色大虚线框为企业已有业务体系，绿色大虚线框为新部署的 AbloEx 零信任控制面，橙色大虚线框为受控执行与隔离沙盒面。
>   - **倒角圆角框 `( ... )`**：业务 Agent 智能体（仅负责思考推理，零生产凭据）。
>   - **直角矩形框 `[ ... ]`**：AbloEx 内核确定性治理模块与审计引擎。
>   - **双边框 `[[ ... ]]`**：受控业务连接器（真实私钥受控驻留点）与**受控隔离沙盒（MicroVM / Docker 硬件级物理隔离环境）**。
>   - **菱形框 `{ ... }`**：策略规则判定点（免审放行 vs 人机审批）与调用类型路由。
>   - **圆柱形 `[( ... )]`**：企业核心底层生产数据库，以及**不可篡改审计链存证库（SHA-256 Merkle / WORM 存储）**。
>   - **药丸框 `([ ... ])`**：外部系统与参与者（业务用户、人类合规主管、MCP 协议网关、企业外部 SIEM / SOC 监控平台）。
> - **箭头样式区分**：
>   - **细实线 (`──>`)**：业务面原生数据流（User、LLM 与各类 Agent 之间的推理派发与响应交付）。
>   - **虚线 (`┈┈>`)**：AbloEx 非侵入切面代理（MCP 拦截提议、注册 Principal、回填脱敏安全结果，以及 SIEM 异步日志流）。
>   - **粗实线 (`══>`)**：控制面强约束与生产/沙盒执行（状态机跃迁、人类审批签名、携带单次许可调用生产系统、在沙箱内隔离运行，以及事务内写入不可篡改审计链）。

#### 关键安全干涉点说明：
1. **规划与准入（G1）**：主管 Agent 启动时强绑定至认证的四元组 `Principal`，明确项目归属与角色集合，从根源切断未授权跨项目横向穿透。
2. **委托衰减（G2）**：子任务派生时，权限集与配额严格遵循单调收敛公理 $\text{Scope}(Child) \subseteq \text{Scope}(Parent)$，子 Agent 绝无提权可能。
3. **提议模式锁（G3）**：拦截 Agent 意图，校验 JSON Schema 与乐观并发控制版本号（`expected_version`），防止并发竞争修改。
4. **全祖先配额锁（G4）**：在排他行级数据库事务中原子核验并扣减委托链所有祖先节点的累计预算（`max_units` 与 `max_calls`），彻底封杀化整为零的蚂蚁搬家攻击（Smurfing）与 TOCTOU 竞态。
5. **内核反自我审批（G5/G6）**：针对涉及资金、转账或基础设施变更的高危动作，内核硬编码物理拒绝非人类主体的审批请求（`REVIEWER_REQUIRED`），强制由经独立认证的人类合规主管签署。
6. **单次 Ed25519 许可锁（G7）**：准入通过后签发秒级一次性消费签名 Permit，并在外部执行前将状态机原子推进至 `DISPATCHED`，彻底杜绝网络重试引发的重复执行与资金双花。
7. **受控连接器隔离与脱敏（G8）**：真实数据库连接串、支付密钥驻留于受控连接器内部，执行结果经字段级递归脱敏后安全回填给 Agent 上下文。
8. **不可篡改存证（G9）**：全生命周期事件以 SHA-256 链接入 Merkle 哈希链，提供满足金融与监管合规的法证级证据链。

---

## 2. Agent 权威身份绑定与指纹体系

### 2.1 权威四元组身份凭证（Principal）

在 AbloEx 中，Agent 既不是模糊的字符串会话标识，也不是共享运行环境凭据的黑盒机器人，而是在配置快照与密码学级别强绑定的第一公民（First-Class Entity）。

每一次任务发起、权限委托、动作提议和执行消费，必须出示不可变的权威主体对象 `Principal`：

```python
@dataclass(frozen=True)
class Principal:
    tenant_id: str                          # 租户物理隔离域 (Tenant)
    subject_id: str                         # 归属的人类法定责任主体 (User/Human)
    workload_id: str                        # 运行负载模板与物理类型 (Workload Profile)
    agent_id: str | None = None             # 具体的 Agent 实例唯一标识 (Agent Instance)
    project_ids: tuple[str, ...] = ("default",) # 允许操作的项目隔离域
    roles: tuple[str, ...] = ("operator",)      # 被授予的 RBAC 角色集合
```

每个 Principal 拥有一个由不可变属性派生的全局唯一确定性哈希指纹：

$$\text{Principal.key} = \text{SHA-256}(\text{tenant\_id} \parallel \text{subject\_id} \parallel \text{workload\_id} \parallel (\text{agent\_id} \lor \text{""}))$$

### 2.2 启动期配置锁定的身份完整性验证

系统在启动时加载不可变策略快照并执行严格校验，请求中调用方自称的身份字段一律被忽略：
- **Agent 与人类互斥性约束**：`workload.kind == "agent"` 与 `identity.agent_id is not None` 在逻辑上强制充要等价。Agent 工作负载必须且只能绑定唯一的 `agent_id`；人类工作负载严禁携带 `agent_id`。
- **法定责任主体绑定**：任何 Agent 的 `subject_id` 必须显式绑定已注册的人类主管用户（如 Alice），确保 Agent 的任何链上操作都能穿透回溯到法定自然人。
- **全局指纹排重**：策略中严禁存在碰撞的 `(user_id, workload_id, agent_id)` 组合，彻底杜绝混淆代理（Confused Deputy）冒名顶替。

---

## 3. 五层纵深防御权限梯度（5-Tier Privilege Hierarchy）

AbloEx 对 Agent 的工具调用实施从物理形态到单次调用的 5 层收敛控制，权限在每一层只能单调收窄，绝对不可向外突破：

```mermaid
flowchart TD
    subgraph L1["第 1 层：工作负载物理形态分级 (Workload Kind)"]
        W1["Human Workload (人类用户)"]
        W2["Agent Workload (自主智能体)"]
        W3["Service Workload (审计与系统服务)"]
        W1 -.->|独占| P1["tasks.review (人工审批权)"]
        W2 -.->|内核硬编码阻断| P2["严禁审批动作，配置 approver 角色也直接拦截"]
    end

    subgraph L2["第 2 层：工作负载能力上限天花板 (Workload Ceiling)"]
        C1["只读分析类 Agent: 仅允许 orders.read"]
        C2["执行类 Agent: 仅允许 orders.refund"]
        C3["超限阻断: 越过该天花板的动作提议一律判定 POLICY_DENIED"]
    end

    subgraph L3["第 3 层：RBAC 三级作用域分级 (Scope Hierarchy)"]
        S1["Tenant 租户级"] --> S2["Domain 业务领域级 (如 commerce)"] --> S3["Project 项目级 (如 demo)"]
    end

    subgraph L4["第 4 层：细粒度资源与属性策略分级 (Resource ABAC)"]
        R1["精确匹配: 工具名 + 资源统一标识符"]
        R2["动态前置条件: resource_attributes (如 status == active)"]
        R3["风险阈值判定: 单次动作最大配额 max_units"]
        R4["审批触发判定: approval_required == true"]
    end

    subgraph L5["第 5 层：动态运行期委托配额单调递减 (Delegation Attenuation)"]
        D1["最大调用次数 (max_calls) 递减扣减"]
        D2["业务消耗额度 (max_units) 沿祖先链原子扣减"]
        D3["有效期 (ttl_seconds) 只能缩短，绝不可延长"]
        D4["委托深度 (delegation_depth) 递减至 0 时禁止再分叉子任务"]
    end

    L1 --> L2 --> L3 --> L4 --> L5
```

### 3.1 权限计算的数学契约

对于任意主体 $P$ 尝试对资源 $R$ 执行工具操作 $T$，其实际最终有效权限集合 $\text{EffectivePermissions}(P, T, R)$ 严格定义为 5 层的交集：

$$\text{EffectivePermissions} = \text{RoleBindings}(P) \cap \text{WorkloadCeiling}(P) \cap \text{ResourcePolicy}(T, R) \cap \bigcap_{G \in \text{Ancestors}} \text{GrantPermissions}(G)$$

- **显式拒绝优先（Explicit Deny Overrides All）**：任何匹配到 `effect = "deny"` 的规则拥有最高裁决权，立即阻断。
- **精确命名无通配符**：工具与资源标识符执行强一致字符比对，策略中 `*` 不充当任意正则通配符，防止路径穿越模糊匹配。

---

## 4. 针对高级攻击链的五重封杀机制

在热钱包、大额转账与高权限生产环境中，攻击者会利用各种漏洞试图绕过安全策略。AbloEx 内置了专门针对高危攻击链的硬核防线：

```mermaid
flowchart TD
    subgraph 常见高级攻击链["常见高级攻击手法"]
        M1["手法 1：化整为零 / 萨拉米香肠攻击 (Smurfing)<br/>连续发起 5000 笔 1.99 BTC 小额出金绕过单笔审核"]
        M2["手法 2：并发竞争条件 (Race Condition / TOCTOU)<br/>1 毫秒内并发打出 1000 笔请求穿透累计阈值"]
        M3["手法 3：混淆代理与私钥窃取 (Exfiltration)<br/>诱导运维 Agent 越权读取敏感密钥并外发"]
        M4["手法 4：伪造审批回调 (Approval Spoofing)<br/>注入诱导 Agent 自我审批或篡改审批标记"]
        M5["手法 5：凭据回放与重放攻击 (Permit Replay)<br/>截获已核准的放行凭证进行二次提款"]
    end

    subgraph AbloEx五重封杀防线["AbloEx 五重核心封杀机制"]
        D1["防线 1：全祖先累计预算原子锁 (max_units)<br/>锁定任务生命周期累计消耗总额，超额即 BUDGET_EXCEEDED"]
        D2["防线 2：数据库强一致性行级锁<br/>同一事务内排队原子扣减，并发请求穿透失败"]
        D3["防线 3：项目隔离 + 递归脱敏 (safe_result)<br/>跨域判定 POLICY_DENIED，私钥强制置换 [REDACTED]"]
        D4["防线 4：反自我审批与职责分离 (Anti-Self-Approval)<br/>Agent 主体严禁审批，必须独立人工在控制台审核"]
        D5["防线 5：单次消费 Ed25519 许可锁 (Single-Use Permit)<br/>状态机跃迁锁定，二次出示触发 PERMIT_REPLAY 报警"]
    end

    M1 -->|针对单笔限额漏洞| D1
    M2 -->|针对并发读写延迟| D2
    M3 -->|针对权限边界不清| D3
    M4 -->|针对状态判定漏洞| D4
    M5 -->|针对凭据有效期漏洞| D5
```

### 4.1 防线详解

1. **防线 1：全祖先累计预算原子锁（`max_units` 与 `max_calls`）**
   - 传统风控往往只检查“单笔金额是否大于阈值”，黑客通过高频小额转账（蚂蚁搬家攻击）可在数分钟内排空资金池。
   - AbloEx 的 Grant 机制约束的是**整棵委托子树生命周期内的累计总配额**。根任务限定总额度后，所有派生子 Agent 的消耗均实时累加到父级，一旦累计额度超限立即抛出 `BUDGET_EXCEEDED` 阻断。
2. **防线 2：数据库强一致性事务锁（Anti-TOCTOU）**
   - 传统系统采用“先查询当前累计总额、再比对限额、最后执行插入”，在瞬时并发下存在读写时差漏洞。
   - AbloEx 的 `service.dispatch()` 运行在严格排他的数据库行级事务中，在同一事务内完成整条委托链的配额校验与扣减，彻底阻断并发穿透。
3. **防线 3：密码学项目隔离与递归数据脱敏**
   - 开发者工作站绑定的主体仅拥有 `office-dev` 项目作用域，对属于 `core-settlement` 的热钱包签名机无权提议任何动作。
   - 即使连接器或工具调用返回了包含密钥或诊断日志的报文，`safe_result` 在报文离开沙箱前递归扫描并将全部私钥清洗为 `[REDACTED]`。
4. **防线 4：严格反自我审批与审批人资格强核验**
   - 策略引擎强制 `human_required = true` 与独立审批组绑定。
   - 即使 Agent 获得了带有审批权限角色的凭据，内核在物理逻辑上硬编码拦截任何 Agent 主体调用 `decide()`，必须由独立合规审核员在专用控制台完成决策。
5. **防线 5：单次消费 Ed25519 签名许可锁**
   - 任何高危动作在执行前必须申请带有毫秒级短时有效期的 Ed25519 Permit。
   - 内核在调度时先将执行状态机推进到 `DISPATCHED`，再调用底层工具。任何已被消费或过期的 Permit 二次提交立即被判定为 `PERMIT_REPLAY` 拦截并记入高危安全告警。

---

## 5. 核心动作状态机与执行生命周期

一个受 AbloEx 管控的工具调用遵循严格单向流转的状态机：

```mermaid
stateDiagram-v2
    [*] --> PREPARED: propose 提议动作并绑定不可变参数摘要
    PREPARED --> APPROVAL_REQUIRED: 策略命中需审批规则
    PREPARED --> DISPATCHED: 免审规则直接进入调度
    APPROVAL_REQUIRED --> APPROVED: 独立合规人工核准
    APPROVAL_REQUIRED --> REJECTED: 审批驳回 / 策略变更使审批作废
    REJECTED --> [*]
    APPROVED --> DISPATCHED: 验证短期 Permit 并原子扣减祖先预算
    DISPATCHED --> SUCCEEDED: 外部连接器报告成功并清洗输出
    DISPATCHED --> FAILED: 连接器抛出明确无副作用异常
    DISPATCHED --> UNKNOWN: 外部网络超时或下游状态不确定
    UNKNOWN --> RECONCILED: 通过只读下游对账凭据消除不确定性
    RECONCILED --> SUCCEEDED
    SUCCEEDED --> [*]
    FAILED --> [*]
```

### 5.1 执行状态定义与幂等保障

| 执行状态 | 状态语义与安全约束 |
| :--- | :--- |
| `PREPARED` | 动作草案已生成，参数与策略版本已哈希固化，尚未产生任何物理副作用。 |
| `APPROVAL_REQUIRED` | 命中高危阈值，挂起等待独立人工在控制台审核。 |
| `DISPATCHED` | Permit 已被单次消费核销，祖先预算已扣减，执行进入外部连接器阶段。 |
| `SUCCEEDED` | 连接器报告成功，响应结果经由 `safe_result` 脱敏后落库。 |
| `FAILED` | 连接器抛出 `NoEffectError`，明确证明下游未产生实质改变，已扣减预算安全回滚。 |
| `UNKNOWN` | 发生网络断连或服务崩溃，无法确定外部效果，**坚决禁止盲目重试，防止双花**。 |

- **防重放机制**：数据库中不依赖软标记字段，而是通过执行记录主键和不可逆的状态跃迁保证唯一性。重复提交相同的 `idempotency_key` 直接返回已准入的执行结果，避免重复执行。
- **业务对账与租约保护（Reconciliation）**：针对 `UNKNOWN` 状态，任务所有者调用 `reconcile_execution` 获取排他租约，由连接器执行只读反查证据，未取得确凿结果前保持不确定状态。

### 5.2 受控代码执行沙盒与硬件级隔离（Execution Sandboxes）

在许多复杂的 Agent 工作流中，智能体需要执行动态生成的 Python、Bash 或不可信分析脚本（例如数据分析、代码补丁验证、文本抓取解析）。如果直接在业务 Agent 宿主进程或共享 Pod 容器内运行，恶意提示词注入可诱导 Agent 读取环境变量（泄露云控制台凭据、K8s SA Token）甚至利用 Linux 内核 0day 实施容器逃逸。

AbloEx 针对不可信代码执行建立了专门的**双轨受控执行边界**：
- **结构化业务 API 与资产转账**：统一走**可信连接器（Connectors）**，Agent 内存零私钥驻留。
- **动态代码与命令行执行（`sandbox.exec` / `sandbox.microvm`）**：强制重定向至**受控隔离沙盒**中运行。

#### 1. 容器级网络断连沙箱（Docker Runner: `sandbox.exec`）
- **物理断网隔离（Network Isolation）**：容器启动时强制附加 `--network none`，杜绝任何外联通信、反弹 Shell 或跨主机网络横向渗透。
- **零宿主目录挂载（No Host Mounts）**：严格禁止挂载宿主机文件系统或共享工作区，从根源阻断符号链接跨租户穿越攻击。
- **不可变镜像强哈希绑定（Immutable Pinned Image）**：镜像名称必须强制携带 SHA-256 摘要（如 `python:3.11-slim@sha256:...`），防御镜像投毒与中间人篡改。
- **物理配额硬限制与看门狗熔断**：严格约束容器 CPU、内存与执行超时（`timeout_seconds`），防止死循环消耗集群资源发起拒绝服务攻击。

#### 2. 硬件级微虚拟机沙箱（MicroVM Runner: `sandbox.microvm`）
针对多租户公有云或极高危金融环境，AbloEx 支持对接 Kata Containers（QEMU / Cloud-Hypervisor / Firecracker）与 gVisor（runsc）：
- **硬件虚拟化硬件级硬隔离**：利用 CPU 硬件辅助虚拟化（Intel VT-x / AMD-V），为每个沙箱实例分配专属独立的微内核 Guest OS（Guest Kernel）。
- **彻底杜绝内核级容器逃逸**：即使执行的恶意代码攻破了沙盒内的 Linux 内核，也无法逃逸触碰宿主机物理内核。
- **运营者资质防伪证明（`RuntimeQualification`）**：要求对宿主机安全守护进程与 MicroVM 运行时配置生成 SHA-256 摘要并绑定有效期，防止沙箱在运行时被静默替换或恶意降级。

无论代码在 Docker 还是 MicroVM 沙箱中运行，其标准输出和错误流必须经过**递归脱敏引擎（Recursive Redactor）**，在报文离开沙箱前强制将敏感私钥、API Key 和密码清洗为 `[REDACTED]` 后方可安全回填给 Agent 上下文。

---

## 6. 不可篡改审计链与外部状态锚定

### 6.1 事务内哈希链（Hash-Chained Audit Events）

所有的动作提议、审批决定和调度事件均在同一数据库本地事务内写入 `audit_events` 表。每条审计事件包含前向哈希指针，形成严格的密码学单向不可篡改链条：

$$\text{record\_hash} = \text{SHA-256}(\text{prev\_hash} \parallel \text{event\_id} \parallel \text{timestamp} \parallel \text{task\_id} \parallel \text{principal} \parallel \text{kind} \parallel \text{metadata})$$

任何对历史行记录的篡改、乱序或插入操作，均会在整链校验时触发哈希不匹配阻断。

### 6.2 外部签名检查点（Cryptographic Checkpoint Anchoring）

为了防范具有数据库最高写权限的特权管理员恶意截断尾部审计日志：
- `create_checkpoint()` 提取当前链头哈希 `head_hash` 与事件序列总数 `sequence_count`，使用独立的离线审计私钥生成 Ed25519 签名凭证。
- 签名凭证异步推送到外部 WORM（Write Once Read Many）只读审计日志存储或公共时间戳服务。
- `verify_checkpoint()` 可在毫秒内验证整条链的完整性，任何尾部截断攻击均会被即刻捕获。

---

## 7. 云原生 Kubernetes 部署拓扑深度剖析

在生产环境中，AbloEx 控制面组件与业务 Agent 的物理部署拓扑直接决定隔离强度与资源效率：

```mermaid
flowchart TD
    subgraph 模式A["模式 A：同 Pod 边车模式 (Same-Pod Sidecar)"]
        subgraph PodA["业务 Pod (共享 Network Namespace)"]
            AgentA["业务 Agent 容器"]
            SidecarA["AbloEx Sidecar (本地代理)"]
            AgentA -->|127.0.0.1 / UDS 极低延迟| SidecarA
        end
    end

    subgraph 模式B["模式 B：独立集群服务网关 (Central Gateway Service) - 推荐"]
        subgraph AppNS["业务应用命名空间 (App Namespace)"]
            AgentB["业务 Agent Pods (Python/Go/Node.js)"]
        end
        subgraph SecNS["专有安全命名空间 (Restricted Namespace)"]
            AbloExGateway["AbloEx 网关集群 (Deployment + HPA)"]
            Vault["KMS / HashiCorp Vault (签名私钥集中受护)"]
            AbloExGateway --- Vault
        end
        AgentB -->|mTLS / 集群内 DNS 服务发现| AbloExGateway
    end

    subgraph 模式C["模式 C：专有隔离安全节点池 (Dedicated Secure Node Pool)"]
        subgraph GeneralPool["通用业务节点池"]
            AgentC["业务 Agent 容器"]
        end
        subgraph SecurePool["污点隔离专有节点池 (Tainted Nodes)"]
            RunnerC["硬件级虚拟化沙箱 (Kata Containers / MicroVM)"]
            AbloExCtrl["AbloEx 执行控制器"]
            AbloExCtrl --> RunnerC
        end
        AgentC -->|跨节点安全调用| AbloExCtrl
    end
```

### 7.1 三种部署形态全方位对比矩阵

| 评估维度 | 模式 A：同 Pod Sidecar | 模式 B：独立集群服务网关（推荐） | 模式 C：专有隔离安全节点池 |
| :--- | :--- | :--- | :--- |
| **隔离级别** | 中等（共享 Pod 网络与 IPC 命名空间） | **高**（Pod 级进程、网络与命名空间强隔离） | **最高**（硬件虚拟化与物理机内核完全物理隔离） |
| **签名私钥暴露面** | 随业务 Pod 副本分散扩散到每个节点 | **集中收敛**（私钥仅保存在 Restricted 安全 Pod 中） | **硬件受护**（私钥锁定在 TEE / HSM 硬件模块中） |
| **网络调用延迟** | 极低（< 0.5ms，走本地回环环回网络或 UDS） | 低（2ms ~ 5ms，走集群内服务网络与 mTLS） | 中等（5ms ~ 15ms，含微虚拟机启动开销） |
| **资源开销** | 较高（Sidecar 数量随业务 Pod 副本线性倍增） | **最低**（共享弹性 Deployment，支持 HPA 按需扩缩） | 较高（需配置专属物理节点池与硬件虚拟化支持） |
| **生命周期解耦** | 耦合（安全规则或边车升级易引发业务 Pod 重启） | **完全解耦**（安全控制面平滑热升级，业务零感知） | **完全解耦**（计算与调度生命周期独立运维） |
| **多语言生态支持** | 良好（通过 localhost REST 端口接入） | **极佳**（支持 HTTP REST API、gRPC 与标准 MCP） | **极佳**（通过标准控制面调度接口交互） |

### 7.2 生产落地推荐准则

1. **企业多应用微服务与分布式多 Agent 协作**：
   - 强烈推荐 **模式 B（独立集群服务网关）**。
   - 业务 Agent 无需感知底层安全存储细节，统一通过 mTLS 访问安全网关。签名私钥完全与业务容器物理隔离，安全团队可独立发布新的策略快照，对业务运行零干扰。
2. **高危任意代码执行（Devin / AutoDev 类代码解释器）**：
   - 结合 **模式 C（专有隔离节点池）**。
   - 将 Python/Bash 代码执行路由至配置了 Kata Containers 或 gVisor（runsc）的专有节点，阻断任何可能的容器逃逸与内网侧向扫描。

---

## 8. 安全边界与非目标（Security Boundaries & Non-Goals）

为了确保工程落地与威胁模型的客观性，明确以下安全边界与非目标声明：

1. **同进程可信边界**：
   - 当在纯 Python 单进程环境中使用 SDK 时，宿主环境被视为完全可信。若攻击者已经取得宿主进程的任意内存读写特权，可绕过进程内 SDK。需要强安全隔离的场景，必须通过独立安全网关或沙箱容器部署。
2. **连接器凭据防绕过**：
   - 业务后端系统（如数据库、第三方支付网关）必须在网络与认证层面强制要求“仅接收来自 AbloEx 网关的合法请求”，严禁 Agent 持有能直连后端的持久凭据。
3. **内容检测的防御纵深**：
   - 本地规则引擎与外部检测服务（如 Google Model Armor）提供高效的风险过滤，但不能保证捕获所有未知零日注入攻击。系统的绝对安全由底层的强权限隔离、预算锁与人工审批共同构成闭环防御。
4. **特权管理员审计约束**：
   - 框架哈希链保证日志在应用层不可篡改；针对具有全盘擦除权限的云服务商超级管理员，必须结合外部只读检查点与 WORM 日志管道实现合规保留。
