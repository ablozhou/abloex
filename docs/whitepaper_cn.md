<p align="center">
  <img src="imgs/abloex-text.png" alt="AbloEx" width="160">
</p>

# AbloEx 核心安全价值与多 Agent 框架治理白皮书

[English](whitepaper.md) | [简体中文](whitepaper_cn.md) · [首页](../README_CN.md) · [技术架构](technical_architecture_cn.md) · [用户指南](user_guide_cn.md)

本文档深入阐述 AbloEx 的架构哲学、多 Agent 框架兼容性、非侵入性接入方案、7 阶段全生命周期介入机制，以及相较于业界已有安全方案（Guardrails、API 网关、框架内置 HITL、沙箱）的深度对比。

---

## 1. 核心定位：从“概率性文本防御”到“确定性内核准入”的范式转变

当前业界多数 AI 安全产品仍停留在“概率性防御”层面：试图通过更强的提示词工程、Guardrails 分类模型或向量检测来阻拦越狱和恶意意图。然而，只要大语言模型（LLM）本身具备概率涌现性，基于自然语言的防御就必然存在被间接提示词注入（Indirect Prompt Injection）突破的数学概率。

**AbloEx 的架构哲学是：假定大语言模型随时可能被越狱、被操纵或产生幻觉，但通过底层确定性的操作系统级治理内核，彻底封死其越权和作恶的物理路径。**

```mermaid
flowchart LR
    subgraph Cognitive["不受信任的认知空间 (Probabilistic and Untrusted)"]
        direction TB
        LLM("大语言模型推理与自主规划")
        Inject(["间接提示词注入风险 (Indirect Injection)"])
        Halluc(["幻觉失控与越狱风险 (Jailbreak / Hallucination)"])
        Agents("多 Agent 复杂任务分拆与协同")
    end

    subgraph Kernel["确定性的物理执行与治理内核 (Deterministic Kernel)"]
        direction TB
        K1["1. 身份防伪四元组 (Principal)"]
        K2["2. 单调权限衰减律 (Monotonicity)"]
        K3["3. 全祖先累计配额行级锁 (Anti-Smurfing)"]
        K4{"4. 内核反自审与人机协同 (HITL)"}
        K5["5. 单次消费 Ed25519 许可 (Anti-Replay)"]
        K6["6. 物理断网瞬态沙盒与 MicroVM 隔离"]
        K7["7. 事务内 Merkle 链式哈希审计 (WORM)"]
    end

    subgraph Physical["真实企业受控生产空间 (Enterprise Assets)"]
        direction TB
        Prod["企业核心数据库 / 金融出金支付 / 核心云基建"]
    end

    Cognitive ==>|"提议结构化参数 (ActionSpec)"| Kernel
    Kernel ==>|"单次许可 + 零凭据受控执行"| Physical

    style Cognitive fill:none,stroke:#dc2626,stroke-width:2px,stroke-dasharray: 5 5;
    style Kernel fill:none,stroke:#16a34a,stroke-width:2px;
    style Physical fill:none,stroke:#2563eb,stroke-width:2px;
```

---

## 2. 框架兼容性与非侵入性接入方案

企业通常已经基于 LangChain、LangGraph、CrewAI、AutoGen、Semantic Kernel 或自研框架构建了复杂的业务 Agent，强制重构业务代码是不现实的。AbloEx 采用**控制面解耦与协议透明代理**设计，实现零摩擦、非侵入性嵌入：

### 2.1 协议级透明接入：Anthropic Model Context Protocol (MCP)
- **接入方式**：将 AbloEx 直接作为标准的 MCP Server 运行（支持 stdio 和 SSE 传输）。
- **非侵入体现**：Agent 编排框架（如 Claude Desktop、Cursor、支持 MCP 的智能体）只需将其视作标准工具源。Agent 看到的依然是普通的工具定义，但工具底层的每一次调用都被强制重定向至 AbloEx 内核进行凭据隔离与权限裁决，业务代码零改造。

### 2.2 网络边界接入：HTTP REST 安全网关（跨语言治理）
- **接入方式**：在 Agent 运行环境与生产资源之间部署 AbloEx HTTP Gateway。
- **非侵入体现**：无论上层 Agent 是使用 Python、Go、Rust、Java 还是 Node.js 构建，均只需通过标准的 REST API 发起调用。Agent 进程内**不注入任何高危凭据（API Keys、连接串、私钥）**，仅持有对应其 Principal 的短期 Bearer Token。

### 2.3 编排级原语扩展：LangGraph 与 Google ADK / Model Armor
- **LangGraph**：AbloEx 提供开箱即用的状态节点（Node）与中断控制器。当动作触发风控策略（如金额超限）时，直接挂起 LangGraph 状态图，等待外部合规审核员审批，审批通过后凭一次性 Ed25519 许可自动唤醒流水线。
- **Google ADK / Model Armor**：作为内容安全与数据脱敏的插件层。在任务提议阶段前置拦截注入载荷，在执行完成阶段对返回的敏感业务数据进行递归脱敏（Redaction），阻断敏感信息回流至上下文窗口。

---

## 3. 全生命周期微观介入机制（介入多 Agent 的每个环节）

AbloEx 并不在工具执行的最后一步做简单拦截，而是在 Agent 协作的 7 个微观生命周期环节层层收敛：

```mermaid
flowchart TD
    S1["1. 任务规划与身份准入"] --> S2["2. 任务分解与向下委托"]
    S2 --> S3["3. 工具调用提议与参数校验"]
    S3 --> S4["4. 配额预占与累计预算锁定"]
    S4 --> S5{"5. 是否触发 HITL 人工审批?"}
    S5 -- 是 --> S6["独立合规员签名审批"]
    S5 -- 否 --> S7["内核签发单次 Ed25519 许可"]
    S6 --> S7
    S7 --> S8["6. 双轨受控执行与隔离沙盒"]
    S8 --> S9["7. 事务内 Merkle 链式哈希审计归档"]

    style S1 fill:none,stroke:#2563eb,stroke-width:1.5px;
    style S2 fill:none,stroke:#2563eb,stroke-width:1.5px;
    style S3 fill:none,stroke:#2563eb,stroke-width:1.5px;
    style S4 fill:none,stroke:#2563eb,stroke-width:1.5px;
    style S5 fill:none,stroke:#ea580c,stroke-width:1.5px;
    style S6 fill:none,stroke:#ea580c,stroke-width:1.5px;
    style S7 fill:none,stroke:#16a34a,stroke-width:1.5px;
    style S8 fill:none,stroke:#16a34a,stroke-width:1.5px;
    style S9 fill:none,stroke:#16a34a,stroke-width:1.5px;
```

### 环节 1：任务规划与身份绑定（Intent & Task Creation）
- **介入逻辑**：当主管 Agent 启动新任务时，必须以经认证的四元组 `Principal (Tenant, Domain, Project, Identity)` 注册根任务。
- **安全效果**：杜绝 Agent 凭空伪造高权限身份。缺少目标 `project_ids` 绑定的操作在入口处即被拒绝，防止横向穿透到无关业务域。

### 环节 2：任务分解与向下委托（Delegation & Monotonic Attenuation）
- **介入逻辑**：当主管 Agent 将子任务分派给执行 Agent（如从 Planner 派给 Tool Runner）时，AbloEx 强制执行**数学单调递减律**：
  $$\text{Child Scope} \subseteq \text{Parent Scope}, \quad \text{Child Budget} \le \text{Parent Remaining Budget}$$
- **安全效果**：子 Agent 即使被外部恶意输入诱导越狱，也绝对无法申请超出父级初始范围的工具，杜绝权限逆向膨胀。

### 环节 3：工具调用提议（Tool Proposal & Schema Validation）
- **介入逻辑**：Agent 不直接“执行”工具，而是向内核发起“提议（Propose）”，携带操作意图、严格结构化参数与乐观并发版本号（`expected_version`）。
- **安全效果**：在执行前验证参数合法性并锁定操作目标，防止执行期间参数被恶意异步脚本篡改。

### 环节 4：配额预占与累计预算锁（Atomic Quota Reservation）
- **介入逻辑**：内核在行级排他事务中，沿整棵委托任务树回溯全祖先节点，累计校验 `max_units`（业务额度，如资金、行数）和 `max_calls`（调用频次）。
- **安全效果**：**彻底防御化整为零的“蚂蚁搬家攻击（Smurfing）”**。无论 Agent 如何将大额操作拆分成极细粒度的小额调用，全祖先累计锁一旦触顶立刻熔断，避免资金池被短时间内排空；同时原子事务阻断了高并发 TOCTOU 竞态穿透。

### 环节 5：人在回路与反自我审批（HITL & Anti-Self-Approval）
- **介入逻辑**：命中高危策略的操作强制挂起为 `PENDING`。审批接口具备硬编码的身份类型检查，仅接受 `kind = "human"` 且属于指定合规审批组（如 `refund-reviewers`）的经认证主体。
- **安全效果**：**根除“自导自演”**。Agent 无法通过自动化脚本或伪造回调来批准自己提议的动作。如果策略在挂起期间被修改，或超出有效时间窗口，许可自动废弃（`APPROVAL_STALE`），杜绝审批时差穿透。

### 环节 6：单次许可签发与双轨受控执行（Permit Lock, Connector & Sandbox Execution）
- **介入逻辑**：准入通过后，内核使用 Ed25519 私钥动态签发单次执行许可，状态机在外部调用前原子推进至 `DISPATCHED`。
- **安全效果**：
  - **杜绝凭据重放与双花**：网络抖动或下游超时引起的重试请求将被内核幂等缓存直接捕获，重复提交相同许可直接报警 `PERMIT_REPLAY`。
  - **双轨受控执行与隔离沙盒**：
    - 对业务 API / 数据调用，由受控连接器（Connector）在隔离进程代理执行并注入单次私钥；
    - 对不可信动态代码 / 脚本执行（`sandbox.exec`），路由至最低资源瞬态沙箱（`DockerRunner` 强制物理断网、禁止宿主机目录挂载、锁定不可变镜像哈希）或硬件级轻量微虚机（`MicroVMRunner` 基于 Kata / gVisor 提供独立 Guest Kernel 隔离，并辅以 `RuntimeQualification` 资质防伪校验），彻底杜绝执行环境逃逸、宿主机提权越狱与数据反向渗漏。
  - **输出递归脱敏**：无论 API 响应还是沙箱控制台输出，均由 `Redactor` 引擎将凭据与敏感字段递归擦除为 `[REDACTED]` 后才返回给 Agent 业务环，杜绝机密外泄。

### 环节 7：不可篡改哈希审计与事后对账（Merkle Chain Audit）
- **介入逻辑**：任务的创建、委托、提议、审批、许可签发与执行结果，全量序列化并生成 SHA-256 Merkle 链式哈希事件。
- **安全效果**：任何对历史审计日志的篡改都会破坏哈希链完整性。配合外部 Ed25519 签名检查点锚定（WORM 存储），即使特权数据库管理员篡改底层记录，外部合规审计员仍可通过检查点离线核验历史完整性，精准厘清因果责任链路。

---

## 4. 与现有安全方案的对比：结构性缺陷 vs. AbloEx 独特价值

为了清晰说明 AbloEx 填补的行业空白，下表对企业当前常见的 4 类 AI/系统安全机制进行了深入对比：

| 维度 / 防护技术 | 1. 提示词与内容过滤器<br>(Llama Guard / NeMo Guardrails) | 2. 传统 API 网关 / IAM<br>(Kong / AWS IAM / OAuth2) | 3. Agent 框架自带的 HITL<br>(LangGraph Interruption) | 4. 虚拟化沙箱<br>(Docker / gVisor / E2B) | **5. AbloEx 治理内核** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **防御本质** | 概率性文本分类模型 | 静态角色与长效令牌验证 | 进程内存中的脚本级逻辑分支 | OS/系统调用与网络/文件隔离 | **确定性跨主体授权与状态机准入** |
| **能否防越狱/注入** | 易被多轮催眠、编码绕过、同形字击穿 | 无法识别自然语言攻击；Agent 持有 Token 即可调用 | 无法防范；Agent 篡改图状态即可绕过 | 无法防范；逃逸只防系统调用，不防业务越权 | **从根源免疫**：即便大模型完全被攻破，无内核授权依然无法物理调用工具 |
| **多层委托配额** | 无状态，无子任务/委托概念 | 仅支持按单账号的静态 Rate Limit，无委托子树聚合 | 依赖开发者在上下文中自行手写计数逻辑，并发下易穿透 | 仅限 CPU/内存/磁盘配额，无业务维度的金额/数量预算 | **全祖先累计预算锁**：自动回溯整棵 Agent 任务树，行级事务原子扣减防 Smurfing |
| **人在回路 (HITL)** | 仅阻断文本输出，不支持异步合规审批流 | 无原生 HITL 审批挂起与状态机机制 | 软编码在同一应用进程内，Agent 容易通过伪造参数自审 | 无业务审批能力 | **内核级物理反自我审批**：强制分离执行 Agent 与人类审批员，防自导自演 |
| **凭据生命周期** | 不涉及凭据管理 | 静态 Bearer Token / API Key，泄露后持续有效 | 凭据常驻在 Agent 宿主内存或环境变量中 | 凭据仍需注入到容器环境变量中，Agent 拥有读取权限 | **零凭据驻留 + 单次 Ed25519 许可**：Agent 内存无真实业务凭据，一次性消费防重放 |
| **审计合规能力** | 纯文本 Prompt/Response 日志，易被篡改 | 仅记录 URL/HTTP 状态码，无法复现 Agent 决策链 | 分散的应用日志，缺乏密码学防篡改保证 | 容器标准输出日志，无法对应业务因果链 | **SHA-256 Merkle 审计链**：不可篡改记录“提议-审批-许可-执行”全生命周期链路 |

### 各类已有方案的核心局限总结：
1. **内容过滤器（Guardrails）**：管得了“说了什么”，管不了“做了什么”。一旦被注入突破，后续防御彻底瘫痪。
2. **传统 API 网关 / 云 IAM**：为人类或固定微服务设计，缺乏对**“自主规划、动态派生子 Agent、层层降权委托”**这一新型软件形态的建模能力，容易陷入“给小了跑不通，给大了全穿透”的困境。
3. **框架内置 HITL**：属于“君子协定”。审批逻辑、工具凭据与 Agent 编排处于同一进程，攻击者利用 Python 运行时反射或修改上下文即可绕过审批。
4. **普通独立沙箱技术**：仅防范底层系统调用溢出，却无法防御高层业务逻辑越权（如果 Agent 在安全容器里合法调用了 `bank_transfer(target="attacker", amount=1000000)`，普通沙箱不会做任何阻拦）；且普通容器沙箱若配置不当（开启网络或挂载卷），极易被提示词注入恶意代码实施宿主机逃逸与内网穿透。AbloEx 将“确定性业务准入内核”与“断网/无挂载瞬态 Docker + 独立 Guest 内核 MicroVM”深度融通，同时解决高层业务越权与底层执行越狱两大死穴。

---

## 5. 总结：AbloEx 的独特商业价值

AbloEx 的独特价值在于：**它不试图做一个更好的大模型，也不试图取代现有的 Agent 编排框架，而是作为企业 AI 时代的“可信执行控制面（Trusted Execution Control Plane）”**。

1. **破除企业落地顾虑**：让金融、政企、医疗等对风险零容忍的行业，敢于把涉及真金白银、核心数据与关键设施的自主 Agent 推向生产。
2. **满足严苛合规要求**：天然符合 SOC 2 Type II、ISO 27001 以及金融监管对“职责分离（SoD）”、“双人复核（Maker-Checker）”、“不可抵赖审计”以及“最小权限原则（PoLP）”的法规划定。
3. **极低集成成本**：通过非侵入的 MCP、HTTP Gateway 以及标准 TOML 策略文件，企业可在数小时内为现有 Agent 体系套上一层数学级的安全护甲。
