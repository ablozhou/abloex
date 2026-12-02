<p align="center">
  <img src="docs/imgs/abloex-text.png" alt="AbloEx" width="240">
</p>

<p align="center">
  <strong>Abloex 分布式多智能体零信任安全框架</strong><br>
  <em>Distributed Multi-Agent Zero-Trust Security Framework</em>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
  <a href="README.md"><img src="https://img.shields.io/badge/Language-English-blue.svg" alt="English Readme"></a>
  <a href="docs/whitepaper_cn.md"><img src="https://img.shields.io/badge/安全白皮书-中文版-brightgreen.svg" alt="Whitepaper CN"></a>
  <a href="docs/technical_architecture_cn.md"><img src="https://img.shields.io/badge/技术架构-中文版-orange.svg" alt="Architecture CN"></a>
  <a href="docs/user_guide_cn.md"><img src="https://img.shields.io/badge/用户指南-中文版-purple.svg" alt="User Guide CN"></a>
  <a href="docs/configuration_cn.md"><img src="https://img.shields.io/badge/策略配置-中文版-teal.svg" alt="Configuration CN"></a>
</p>

---

AbloEx 专注于解决多 Agent 应用在进入企业生产环境与高危业务场景（如自动化财务出金、核心基础设施运维、私有数据访问）时的核心安全难题。它将大语言模型（LLM）的“规划思考”与底层的“安全授权”实施物理剥离，确保 Agent 的任何工具调用均受控于数学上可证明的权限边界、不可逾越的预算限额、无法伪造的人工审批以及单次消费的加密凭证。

当前实现为参考架构。支持 Python 原生 SDK、HTTP REST 安全网关、Model Context Protocol (MCP)、LangGraph 与 Google ADK。

---

## 为什么企业需要 AbloEx：生产落地核心痛点

当前主流多 Agent 框架（如 LangGraph、AutoGen、CrewAI）擅长于提示词编排与自主任务拆解，但普遍缺乏生产级安全控制面。当企业尝试将多 Agent 接入内部核心系统时，面临以下致命风险：

1. **混淆代理越权（Confused Deputy & Lateral Movement）**
   - **痛点**：攻击者通过间接提示词注入（Prompt Injection，如工单、邮件或网页内容），操纵具备广泛内部工具权限的辅助 Agent，横向穿透内网边界并窃取高危凭据（如 2026 年币安 60 亿美元热钱包被盗案）。
   - **AbloEx 封杀**：权威主体（Principal）与项目域（Project Scope）强绑定。办公域 Agent 提议跨域访问生产签名节点直接在内核被判定为 `POLICY_DENIED`，从源头阻断跨域提权。
2. **化整为零偷逃审核（Smurfing / Salami Slicing）**
   - **痛点**：传统风控通常仅设定单笔阈值（如“单笔转账超过 1,000 元需人工审核”）。恶意 Agent 将 1,000 万元拆分为 5,000 笔 1,999 元的小额请求，在数分钟内自动化排空资金池而完全绕过单笔审批。
   - **AbloEx 封杀**：**全祖先累计预算原子锁（`max_units` 与 `max_calls`）**。配额治理覆盖整棵委托子树的生命周期，所有子 Agent 的累计消耗实时汇总扣减，一旦达到上限立即强制阻断（`BUDGET_EXCEEDED`）。
3. **并发竞争穿透（Concurrency Race Condition / TOCTOU）**
   - **痛点**：异步流水线中的 Agent 在 1 毫秒内并发打出上千笔调用。传统应用“先查数据库总额、再比对阈值、再插入”的存在时差漏洞，导致并发穿透预算。
   - **AbloEx 封杀**：内核调度运行于严格排他的行级数据库事务中，在同一事务内完成整条委托链的配额校验与原子扣减，杜绝并发越权。
4. **审批伪造与自我核准（Approval Spoofing & Anti-Self-Approval）**
   - **痛点**：Agent 被诱导生成审批通过的虚假回调，或者持有过宽权限的 Agent 自行批准自身提议的高危动作。
   - **AbloEx 封杀**：内核级**反自我审批（Anti-Self-Approval）**。非人类 Agent 主体调用审批接口在物理层被硬编码拦截（`REVIEWER_REQUIRED`），必须由独立合规主管在安全控制台完成签署。
5. **凭证二次重放与双花（Permit Replay）**
   - **痛点**：网络重试或恶意拦截者重复提交已被执行的高危转账凭据，导致资金重复流出。
   - **AbloEx 封杀**：**单次消费 Ed25519 签名许可（Single-Use Permit）**。状态机在外部调用前即原子跃迁至 `DISPATCHED`，重复出示已消费凭证直接触发 `PERMIT_REPLAY` 拦截并报警。
6. **合规审计黑盒（Compliance Audit Black Hole）**
   - **痛点**：传统应用黑盒日志易被特权管理员篡改或擦除，无法满足金融、SOC2 与 SOX 等严苛审计合规要求。
   - **AbloEx 封杀**：**事务内单向哈希链（Hash-Chained Audit Trail）** 与外部 Ed25519 签名检查点锚定（WORM 存储），实现全生命周期不可篡改审计追踪。
7. **执行环境逃逸与宿主机越狱（Execution Jailbreak & Host Compromise）**
   - **痛点**：当 Agent 具备代码生成与执行能力（如自动化数据清洗、运行 Bash/Python 脚本、SQL 分析）时，提示词注入诱导恶意代码执行系统调用、扫描内网、读取宿主机敏感凭据（如 `/etc/passwd`、云元数据服务 `http://169.254.169.254`、K8s ServiceAccount Token），甚至利用特权挂载逃逸接管宿主机与云基础设施。
   - **AbloEx 封杀**：**双轨最低资源受控沙盒与 MicroVM 硬件级物理隔离**。动态不可信代码从业务宿主进程完全剥离：`DockerRunner` 强制物理断网（`network_disabled=True`）、绝对禁止挂载宿主机目录与 Docker Socket、镜像哈希严格不可变绑定，毫秒级销毁；对极端高危代码执行进一步路由至 `MicroVMRunner`（Kata Containers / gVisor），基于硬件虚拟化提供独立 Guest Kernel 隔离，并辅以 `RuntimeQualification` 资质防伪校验，彻底封死宿主机越狱与侧信道逃逸。

> 深入了解 AbloEx 如何从底层确定性切断提示词注入与业务越权，详情参考 [核心安全价值与多 Agent 框架治理白皮书](docs/whitepaper_cn.md)。

---

## 核心技术卖点与架构支柱

| 技术支柱 | 实现机制 | 业务价值 |
| :--- | :--- | :--- |
| **规划与授权物理分离** | 模型只负责提议 ActionSpec 业务参数；内核裁决权限、预算与审批 | 彻底根除因大模型幻觉或提示词注入造成的越权灾难 |
| **单调权限衰减契约** | $\text{Perm}(Child) \subseteq \text{Perm}(Parent)$，数学上只缩不扩 | 无论 Agent 分叉派生多少层子任务，子级绝对无法超越父级权限 |
| **RBAC + 全四元组 ABAC** | 兼容作用域角色绑定与主体/资源/参数/环境属性；可插拔 **Google CEL / AWS Cedar / Microsoft Regorus (OPA)** | 零学习迁移成本对接三大云开源规则语言，实现细粒度上下文动态准入 |
| **全祖先累计预算锁** | 任务树共享 `max_units` 与 `max_calls`，事务内原子排他扣减 | 彻底封杀小额高频蚂蚁搬家攻击与并发竞争穿透漏洞 |
| **内核级反自我审批** | 硬编码阻断任何非人类 Agent 调用审批；强制要求独立审批组 | 杜绝智能体自导自演，建立真正可信的人机协同安全闭环 |
| **单次消费短效许可** | 基于 Ed25519 签名的秒级 Permit，绑定状态机不可逆跃迁 | 彻底杜绝重放攻击与下游网络重试导致的手续费/资金双花 |
| **事务内防篡改审计链** | 每条状态变更链接前项 SHA-256 哈希，支持外部签名检查点 | 提供满足金融与监管合规的数学级不可抵赖证据链条 |
| **受控瞬态沙箱与 MicroVM 隔离** | `DockerRunner`（物理断网、零宿主挂载、镜像锁定）与 `MicroVMRunner`（独立 Guest 内核、防伪资质） | 彻底根除代码执行环境逃逸、宿主机提权越狱与数据反向外泄通道 |
| **输出深度递归脱敏** | `safe_result` 在报文离开沙箱前强制清洗私钥为 `[REDACTED]` | 彻底切断通过工具调试日志或错误堆栈外泄核心机密的通路 |
| **全生态多协议适配** | 统一支持 Python SDK、REST HTTP Gateway、MCP、LangGraph、ADK | 零改造现有业务代码，以透明安全控制面接入任意多 Agent 框架 |

---

## 框架兼容性与非侵入性接入方案

企业通常已基于成熟的多 Agent 框架构建了复杂的业务流水线。AbloEx 采用**控制面解耦与协议透明代理**设计，实现零摩擦、非侵入性嵌入：

### 1. 传统多 Agent 协同：业务面与数据面混同（缺乏控制面）

在未引入 AbloEx 的传统架构中，Agent 既负责业务规划，又直接持有生产环境凭据直接读写底层系统。业务面与数据面完全混同，一旦遭遇 Prompt Injection 即全盘沦陷：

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

### 2. AbloEx 赋能后的企业级架构：Agent 系统与监管系统分层隔离

引入 AbloEx 后，架构在物理上严格划分为上下三层，**企业 Agent 业务系统**与**独立安全监管系统**彻底分离：

```mermaid
flowchart TB
    %% 第一层：企业 Agent 业务系统
    subgraph Layer1["第 1 层：企业已有 Agent 业务系统 (仅负责规划推理 · 零生产凭据)"]
        direction LR
        User(["业务用户"]) -->|"发起请求"| Agent("多 Agent 编排与 LLM 规划<br/>(LangGraph / ADK / MCP / 自研)")
        Agent -->|"交付响应"| User
    end

    %% 第二层：AbloEx 零信任监管与控制面
    subgraph Layer2["第 2 层：AbloEx 零信任监管与控制面 (独立安全裁决 · 不可旁路)"]
        direction LR
        Auth["1. 身份与作用域准入<br/>RBAC + ABAC (CEL/Cedar/Rego)<br/>单调衰减 · 全祖先配额锁"]
        Human(["2. 独立人类合规审批<br/>(反自我审批 HITL)"])
        Permit["3. 单次 Ed25519 许可签发<br/>& 事务内 Merkle 审计引擎"]

        Auth ==>|"高危挂起推审"| Human
        Human ==>|"核准签署"| Permit
        Auth ==>|"常规放行"| Permit
    end

    %% 第三层：受控执行、隔离沙盒与基础设施层
    subgraph Layer3["第 3 层：受控执行沙盒与基础设施底座 (凭据物理隔离 · 审计存证)"]
        direction LR
        Conn[["受控连接器<br/>(注入私钥调生产 API)"]] -->|"受控调用"| Prod[("企业核心生产系统")]
        Sbox[["隔离执行沙盒<br/>(Docker / MicroVM)"]]
        SIEM(["SIEM 日志 &<br/>WORM 不可篡改存证"])
    end

    %% 跨层清晰流向
    Agent -.->|"1. 拦截动作意图 (ActionSpec)"| Auth
    Permit ==>|"2a. 业务 API 调用"| Conn
    Permit ==>|"2b. 脚本 / 代码执行"| Sbox
    Permit -.->|"3. 结构化日志 & 哈希链"| SIEM
    Layer3 -.->|"4. 递归脱敏安全结果 (Safe Result)"| Agent

    style Layer1 fill:none,stroke:#2563eb,stroke-width:2px,stroke-dasharray: 5 5;
    style Layer2 fill:none,stroke:#16a34a,stroke-width:2px;
    style Layer3 fill:none,stroke:#ea580c,stroke-width:2px,stroke-dasharray: 5 5;
```

> 完整的实体级交互关系与全链路微观拦截架构图，详见 [技术架构与安全规范](docs/technical_architecture_cn.md#11-多-agent-业务生命周期与三面物理隔离架构)。

1. **Anthropic MCP 协议级透明接入**：直接作为标准的 Model Context Protocol (MCP) Server 挂载，Agent 框架视其为普通工具源，底层自动完成凭据物理隔离与权限准入。
2. **HTTP REST 边界网关**：为非 Python 语言 Agent 提供基于 Bearer Token 的治理端点，Agent 运行环境**不注入任何生产私钥或 API Key**。
3. **编排级原语扩展**：开箱即用支持 LangGraph 状态图中断唤醒与 Google ADK / Model Armor 内容安全过滤器。
4. **7 阶段全生命周期微观介入**：
   - `任务准入`：强绑定四元组 Principal，阻断未授权跨项目横向移动。
   - `向下委托`：严格遵循权限与预算单调衰减契约，杜绝子 Agent 提权。
   - `动作提议`：结构化参数校验与版本号绑定，防止执行前参数篡改。
   - `配额预占`：行级事务内原子回溯全祖先累计额度，封杀 Smurfing 小额搬家攻击。
   - `人在回路`：内核硬编码拦截非人类审批（反自我审批），强制独立人工合规签署。
   - `受控执行`：单次 Ed25519 许可预置 `DISPATCHED` 状态，杜绝重放，结果递归脱敏。
   - `存证对账`：全事件 SHA-256 Merkle 链式哈希归档，提供法证级不可抵赖证据链。

> 关于 7 阶段全生命周期微观介入机制的详细时序推演与状态转移，详情参考 [白皮书第 3 节：全生命周期微观介入机制](docs/whitepaper_cn.md#3-全生命周期微观介入机制介入多-agent-的每个环节)。

---

## 体系化横向对比：现有安全方案的结构性缺陷 vs AbloEx 独特价值

| 维度 / 防护技术 | 1. 提示词与内容过滤器<br>(Llama Guard / NeMo Guardrails) | 2. 传统 API 网关 / IAM<br>(Kong / AWS IAM / OAuth2) | 3. Agent 框架自带 HITL<br>(LangGraph Interruption) | 4. 虚拟化沙箱<br>(Docker / gVisor / E2B) | **5. AbloEx 治理内核** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **防御本质** | 概率性自然语言分类模型 | 静态角色与长效令牌验证 | 进程内存中的脚本级逻辑分支 | OS/系统调用与网络/文件隔离 | **确定性跨主体授权与状态机准入** |
| **能否防越狱/注入** | 易被多轮催眠、编码绕过、同形字击穿 | 无法识别自然语言攻击；Agent 持有 Token 即可调用 | 无法防范；Agent 篡改图状态即可绕过 | 无法防范；逃逸只防系统调用，不防业务越权 | **从根源免疫**：即便大模型完全被攻破，无内核授权依然无法物理调用工具 |
| **多层委托配额** | 无状态，无子任务/委托概念 | 仅支持按单账号的静态 Rate Limit，无委托子树聚合 | 依赖开发者在上下文中自行手写计数逻辑，并发下易穿透 | 仅限 CPU/内存/磁盘配额，无业务维度的金额/数量预算 | **全祖先累计预算锁**：自动回溯整棵 Agent 任务树，行级事务原子扣减防 Smurfing |
| **人在回路 (HITL)** | 仅阻断文本输出，不支持异步合规审批流 | 无原生 HITL 审批挂起与状态机机制 | 软编码在同一应用进程内，Agent 容易通过伪造参数自审 | 无业务审批能力 | **内核级物理反自我审批**：强制分离执行 Agent 与人类审批员，防自导自演 |
| **凭据生命周期** | 不涉及凭据管理 | 静态 Bearer Token / API Key，泄露后持续有效 | 凭据常驻在 Agent 宿主内存或环境变量中 | 凭据仍需注入到容器环境变量中，Agent 拥有读取权限 | **零凭据驻留 + 单次 Ed25519 许可**：Agent 内存无真实业务凭据，一次性消费防重放 |
| **审计合规能力** | 纯文本 Prompt/Response 日志，易被篡改 | 仅记录 URL/HTTP 状态码，无法复现 Agent 决策链 | 分散的应用日志，缺乏密码学防篡改保证 | 容器标准输出日志，无法对应业务因果链 | **SHA-256 Merkle 审计链**：不可篡改记录“提议-审批-许可-执行”全生命周期链路 |

> 关于与各类现有安全方案（内容过滤器、传统 API 网关、框架内置 HITL、系统调用沙箱）的深度技术剖析与局限性推导，详情参考 [白皮书第 4 节：与现有安全方案的对比](docs/whitepaper_cn.md#4-与现有安全方案的对比结构性缺陷-vs-abloex-独特价值)。

---

## 结构化安全日志与不可篡改审计链（企业合规与可观测性）

AbloEx 针对金融、政企与关键基础设施严苛的合规监管（SOC 2 Type II、SOX、ISO 27001），构建了覆盖全生命周期的双轨审计与安全可观测性底座：

1. **单行结构化 JSON 日志（SIEM 原生摄取）**：
   - 包含权威四元组身份、任务上下文、安全事件类型与经过 `safe_result` 递归脱敏的元数据，私钥与高危凭据物理擦除为 `[REDACTED]`。
   - 原生对接企业 SOC 与日志汇聚平台（Splunk、Datadog、Elasticsearch、OpenTelemetry）。
2. **事务内 SHA-256 Merkle 单向哈希链（防篡改存证）**：
   - 任务准入、委托、提议、配额原子锁、人工审批、单次许可签发与沙箱执行结果，均在同一数据库排他行级事务中串联前项哈希生成事件。
   - 任何事后后向篡改、删除或重新排序，均在数学上导致哈希链失真并触发 `AUDIT_CHAIN_INVALID`。
3. **外部 Ed25519 签名检查点锚定（WORM 介质防抵赖）**：
   - 支持将当前任务审计状态计算摘要并签署为不可伪造的检查点 Token（`create_checkpoint`），独立存储在外部只读存储（WORM）或冷归档中。
   - 即使具有宿主机最高特权的数据库管理员（DBA / Root）篡改底层表，外部合规审计员仍可通过 `verify_checkpoint()` 离线证实历史被截断或篡改。
4. **事务安全 Outbox 投递引擎（At-Least-Once Delivery）**：
   - 采用数据库事务 Outbox 模式，配合分布式租约防并发抢占，确保网络抖动或下游宕机时安全事件不丢不漏，以至少一次保证可靠送达外部审计中心。

---

## 核心实战演练与演示场景

仓库内置 4 个自包含的端到端可运行演示场景，完整覆盖从攻防实战到企业业务落地：

```text
demos/
├── security_attack/    # 币安 10,000 BTC 攻防实战复盘 (混淆代理与横向穿透封杀)
├── security_pipeline/  # 企业安全流水线 (Model Armor 内容门禁、数据脱敏、OTel 监控)
├── business/           # 电商售后退款多 Agent 业务协同 (分层委托、人机审批、幂等验证)
└── http_gateway/       # HTTP REST 治理网关与多角色测试客户端 (多语言 Agent 接入)
```

### 1. 币安 10,000 BTC 热钱包攻防演练（推荐必测）
真实复盘 2026 年币安 60 亿美元热钱包被盗案，对比查看无防护沦陷 vs AbloEx 零信任全链路封杀：
```bash
# 默认分步交互运行 (在 Stage 7 亲手驳回恶意 10,000 BTC 出金)
python -m demos.security_attack

# 全自动无人值守跑完
python -m demos.security_attack --auto

# 对比查看无 AbloEx 防护时的沦陷过程 (私钥泄露，10,000 BTC 被清空)
python -m demos.security_attack --mode naive
```

### 2. 企业综合安全流水线
串联输入提示词注入拦截、财务数据受控披露、未授权外发阻断与审计签名：
```bash
python -m demos.security_pipeline
```

### 3. 电商退款多 Agent 协同与独立审批
演示客服 Agent、退款 Agent、独立合规审批员在严格权限隔离下的业务协同：
```bash
python -m demos.business --interactive
```

### 4. HTTP 安全网关与多角色测试客户端
为非 Python 语言 Agent（Go、Rust、Node.js）提供基于 Bearer Token 的 REST API 治理端点：
```bash
# 启动 HTTP 网关
python -m demos.http_gateway

# 运行自动化多角色测试客户端调用流
python -m demos.http_gateway --client
```

---

## 快速开始

要求 Python 3.11+。从仓库根目录执行以下命令：

### Windows PowerShell

```powershell
# 1. 创建并激活虚拟环境
python -m venv .venv

# 2. 安装基础依赖
.\.venv\Scripts\python.exe -m pip install -e .

# 3. 验证环境与策略规则
.\.venv\Scripts\python.exe -m abloex doctor
.\.venv\Scripts\python.exe -m abloex policy validate config/enterprise.toml

# 4. 运行攻防演练
.\.venv\Scripts\python.exe -m demos.security_attack --auto
```

### Linux / macOS

```bash
# 1. 创建并激活虚拟环境
python3 -m venv .venv

# 2. 安装基础依赖
./.venv/bin/python -m pip install -e .

# 3. 验证环境与策略规则
./.venv/bin/python -m abloex doctor
./.venv/bin/python -m abloex policy validate config/enterprise.toml

# 4. 运行攻防演练
./.venv/bin/python -m demos.security_attack --auto
```

### 可选扩展组件安装

根据生产集成需求，按需安装扩展模块：
```bash
# 安装完整生态依赖 (HTTP 网关、OpenTelemetry 监控、JWT 认证、PostgreSQL 存储、Google ADK)
pip install -e '.[http,otel,identity,postgres,adk,langgraph,mcp]'
```

---

## 文档导航

| 文档模块 | 重点内容与业务价值 |
| :--- | :--- |
| **[核心安全价值白皮书](docs/whitepaper_cn.md)** | 架构哲学（确定性准入 vs 概率性防御）、7 阶段微观介入机制、与现有安全方案（Guardrails、API 网关、沙箱）的深度横向对比 |
| **[用户上手指南](docs/user_guide_cn.md)** | 从零安装、核心概念（Principal、Grant、Permit）、SDK 工作流、受控沙箱与安全审计实战 |
| **[技术架构与安全规范](docs/technical_architecture_cn.md)** | 零信任执行状态机、委托权限衰减数学契约、五重攻击封杀推导、Kubernetes 生产部署拓扑 |
| **[策略与配置参考手册](docs/configuration_cn.md)** | 标准 TOML 策略编写参考（支持原生 `#` 注释），领域实体（Domain / Project / Role / Policy）完整字典 |
| **[生态集成与可观测性指南](docs/security_integrations_cn.md)** | Google ADK / LangGraph / MCP 适配器、Model Armor 内容安全插件、JWT 身份与 OpenTelemetry 监控 |
| **[攻防演练复盘指南](docs/security_attack_demo_cn.md)** | 2026 币安 60 亿美元被盗案技术复盘，混淆代理横向穿透与 AbloEx 零信任防御实操 |

---

## 开源许可证与版权

本项目采用 [Apache-2.0](LICENSE) 许可证开源。版权与署名声明见 [NOTICE](NOTICE)。
