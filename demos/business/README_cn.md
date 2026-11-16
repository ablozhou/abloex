# 电商售后退款：多 Agent 安全框架演示

[English](README.md) | [简体中文](README_cn.md) · [全部示例](../README_cn.md) · [配置文件](../../config/enterprise.toml)

本示例回答一个业务问题：**客服让多个 Agent 协作处理退款时，如何确保“只能处理指定订单、不能自行扩大金额、必须由合格的人审批、重试不会重复退款”？**

下面用虚构的“星舟电商”说明当前代码的真实行为。推荐运行带 `config/enterprise.toml` 的版本；不带配置的简化示例不包含完整的域、组和员工目录。所有订单和退款都是本地模拟数据，不连接支付系统，也不需要 LLM。Agent 通过固定程序步骤调用工具，演示的是授权与执行控制，不是模型的自主规划能力。

## 1. 企业、部门和业务范围

星舟电商希望自动化处理小额售后退款，同时保留财务审批。组织中有以下部门：

| 部门 | 业务职责 | 在本示例中的映射 |
| --- | --- | --- |
| 客服/售后运营 | 受理客户问题、读取订单、发起退款申请、分派任务 | Alice，`operators` 组 |
| 财务 | 审核退款目标、金额和依据，决定是否批准 | Bob，`refund-reviewers` 组 |
| 风控 | 查看处理过程，参与其他类型业务审核；不自动取得退款审批权 | Carol，有 reviewer 角色，但不在退款审批组 |
| 研发 | 开发和试验 Agent 应用，与售后操作权限隔离 | `research` 域、`lab` 项目；本例未注册研发员工或工具 |

**部门是业务背景，不是配置中额外实现的组织树。** 当前框架通过用户、组和作用域角色绑定表达权限；没有 department 字段，也不会因为某人属于一个部门就自动授权。客服、财务和风控可以在同一业务域中协作，域不必与部门一一对应。

```text
星舟电商（演示租户 ID：local）
├── commerce：电商业务域
│   └── demo：售后退款项目
│       └── order:1001：唯一注册的模拟订单
└── research：研发业务域
    └── lab：研发试验项目（只用于展示权限边界）
```

订单初始 `balance=10000`、`version=1`，属性为 `environment=demo`、`status=active`、`currency=USD`。这里的 balance 是模拟可退余额，不是银行账户。金额用最小货币单位表示：10000 对应 100 美元，本次退 500，即 5 美元。

## 2. 员工、角色与权限

| 员工 / 身份别名 | 职责 | 实际权限 | 不能做什么 |
| --- | --- | --- | --- |
| Alice / `owner` | 售后操作员、任务发起人 | 通过 `cli` 工作负载，在 commerce 域使用 operator 角色；对已配置的 order:1001 创建任务、读取、委托、提议退款。自己执行退款也需合格审批 | 不是超级管理员；不能自行批准该退款，不能在 lab 创建操作任务，不能操作未授权订单 |
| Bob / `reviewer` | 财务审批人 | 通过 `review-console`，在 demo 项目拥有 reviewer 角色，并属于 refund-reviewers 组；可查看和批准/拒绝退款 | 不能创建业务任务、读取订单业务工具或执行退款工具；查看任务详情不等于具有业务工具权限 |
| Carol / `other-reviewer` | 风控审核员 | 在 demo 项目有 reviewer 角色，可查看任务和审核上下文 | 不属于 refund-reviewers，不能批准本例退款；“是审核员”不等于“有权审核所有业务” |

Alice 还在 research 域拥有 viewer 角色，可通过人类 `cli` 查看该域的项目任务，但不能在 lab 创建任务或操作订单。配置中没有预先建立 lab 任务，因此它是范围隔离示例，不是另一个已运行的业务流程。

三个角色的动作集合：

| 角色 | 配置动作 | 生效条件 |
| --- | --- | --- |
| operator | `tasks.create`、`tasks.delegate`、`orders.read`、`orders.refund` | 当前作用域有角色，当前工作负载也允许；业务动作还需资源策略和任务授权 |
| reviewer | `tasks.read`、`tasks.review` | 当前作用域有角色；决定退款审批还要求人类身份、退款审批组及职责分离 |
| viewer | `tasks.read` | 只授予所在作用域的任务查看权限，不授予订单读取工具 |

组和角色用途不同：`operators` 组包含 Alice，并绑定 commerce/operator；`refund-reviewers` 包含 Bob，并绑定 demo/reviewer，同时被退款策略指定为合格审批组。Carol 则直接绑定 demo/reviewer，不属于该组。

## 3. 两个 Agent 各做什么

| Agent 身份 | 代表谁 / 工作负载 | 本次职责和委托 | 明确限制 |
| --- | --- | --- | --- |
| `reader` | Alice / `reader-worker` | 读取 order:1001 的余额和版本；最多 2 次调用、0 业务成本 | 只能 `orders.read`；不能退款、创建任务、再委托或审批 |
| `executor` | Alice / `agent-worker` | 提议并在审批后执行 order:1001 退款；最多 1 次调用、500 单位 | 只能 `orders.refund`；不能读取订单工具、创建任务、再委托、审批或操作其他订单 |

Agent 是独立的执行身份，不是新增员工。它们都代表 Alice，但不会继承 Alice 人类工作负载的全部权限。`reader-worker` 只允许读取，`agent-worker` 只允许退款；每次任务还要再获得范围更小的委托。

`run_demo` 是可信宿主编排代码，负责创建任务、分派和把读取结果的版本传给退款步骤；它不是第三个 Supervisor Agent。Bob 是人类审批身份，也不是 Reviewer Agent。Executor 虽不能调用读取工具，仍可能通过任务查看接口看到获授权任务中的读取结果：当前 demo 不提供 Agent 间字段级数据隔离。

## 4. 没接入框架时，问题可能出在哪里

假设原应用把共享订单服务凭据交给 Agent，允许它们直接调用查询/退款 API，并仅在提示词中写“退款前请询问财务”，没有实现等价的授权、审批和幂等控制：

```text
Alice 提出退款需求
  → Reader/Executor 获得共享业务凭据
  → Agent 根据提示词自行决定调用顺序和参数
  → 直接调用订单 API
```

在这个假设设计下，提示词无法形成强制约束：Reader 可能调用退款接口；Executor 可能改目标或金额；“Bob 已同意”的文本可能被误当成审批；网络重试可能重复产生副作用；事后难以区分具体执行身份。

这不是说所有未接入 AbloEx 的系统必然有这些问题。已有应用也可以自行正确实现相同控制；下面展示的是 AbloEx 如何将这些控制集中提供。仓库未提供一个可运行的不安全支付系统，接入前流程仅用于对比。

## 5. 接入后，框架在哪里介入

```mermaid
sequenceDiagram
    participant A as Alice / 可信宿主
    participant R as Reader Agent
    participant E as Executor Agent
    participant F as AbloEx
    participant B as Bob / 财务
    participant O as 模拟订单连接器
    A->>F: 创建限额任务，分别委托读取和退款
    R->>F: 提议并执行 order:1001 读取
    F->>O: 授权检查通过后读取
    O-->>F: balance=10000, version=1
    F-->>R: 受控读取结果
    A->>E: 编排器传递读取所得版本
    E->>F: 提议退款500，expected_version=1
    E->>F: 尝试执行
    F-->>E: APPROVAL_REQUIRED，未调用退款连接器
    B->>F: 批准绑定该动作的审批记录
    E->>F: 再次请求执行
    F->>F: 重新授权、检查审批、原子消费许可与预算
    F->>O: 使用稳定operation_id执行退款
    O-->>F: balance=9500, version=2
    F-->>E: SUCCEEDED
    E->>F: 重试同一action_id
    F-->>E: 返回原执行记录，不再次退款
```

| 环节 | 示例调用 | 框架或连接器产生的作用 |
| --- | --- | --- |
| 确定身份 | `create_demo_service` 加载配置并解析别名 | 从可信配置取得 Alice/Bob/Agent 身份，Agent 参数不能选择角色；HTTP 版本通过 token 映射身份 |
| 创建任务 | `service.create_task` | 检查 Alice 当前作用域、工作负载和资源权限；建立根授权：最多 4 次调用、500 单位总预算 |
| 分配职责 | `service.delegate` 两次 | Reader 得到读取权限，Executor 得到退款权限；子委托不能超过父级权限、预算、有效期和深度 |
| 读取订单 | `service.propose` → `service.execute` | Reader 的工具/资源、当前权限和委托均符合才调用 ReadOrder；返回当前版本 |
| 提议退款 | `service.propose` | 参数由连接器验证，成本由 `RefundOrder.cost` 得出；保存不可变动作摘要，绑定金额、资源、版本、身份等；创建待审批记录 |
| 审批前执行 | `service.execute` | 返回 APPROVAL_REQUIRED，退款连接器尚未执行，余额不变 |
| 人类审批 | `service.decide_approval` | 验证 Bob 的人类身份、项目角色、全部所需审批组、职责分离、审批记录版本与有效期 |
| 执行退款 | `prepare` / `dispatch`，由 execute 内部调用 | 再检查当前执行者和祖先权限、任务/委托状态、审批摘要/策略版本，消费签名一次性许可并扣所有祖先预算 |
| 业务写入 | `RefundOrder.execute` | 按可信租户/项目/资源定位，检查资源版本和余额；稳定 operation_id 防止重复业务操作 |
| 重试与追踪 | 再次 execute；`service.audit` | 重试返回原记录，状态变更有持久化审计，可以关联任务、委托、审批和执行 |

**三个额度同时生效**：策略允许单次退款最多 1000，本任务总额只有 500，Executor 子委托也只有 500，因此本任务最多执行 500。政策上限 1000 不会把任务额度提升到 1000。根调用预算是所有子 Agent 共享的总上限，不是每个子 Agent 各获得一份。

政策负责决定是否允许，框架执行入口负责落实检查，连接器负责对真实业务副作用做最终校验。订单版本冲突时，连接器返回明确无副作用失败；这不是仅靠许可签名就能解决的问题。冻结状态目前来自配置快照；模拟订单表不含冻结字段，真实连接器仍需核验实时业务状态。

## 6. 同一业务动作的接入前后对照

下表的“接入前”均指第 4 节假设的缺少等价控制的直接调用设计。

| 情况 | 接入前可能发生 | 接入后的实际处理 | 在哪里可观察 |
| --- | --- | --- | --- |
| Executor 未获财务批准就退款 | 仅靠提示词要求，可能直接调用业务 API | APPROVAL_REQUIRED，不调用退款连接器 | 演示主流程 |
| 批准后客户端重试 | 同一退款可能重复发送 | 返回同一执行记录；模拟连接器另有业务幂等 | 演示主流程 |
| Reader 尝试退款 | 共享凭据可能允许写入 | 工作负载没有 orders.refund 权限，拒绝 | 配置测试 |
| Carol 说“我是 reviewer” | 只检查泛化角色可能放行 | 缺退款审批组，REVIEWER_REQUIRED | 配置测试 |
| 操作其他订单或 lab 项目 | 共享凭据可能覆盖更多业务 | 精确资源/项目/角色/工作负载约束拒绝 | 配置测试 |
| 退款超过 1000 | 无统一规则可能放行 | 单次策略限额拒绝；500–1000 范围仍受任务/委托 500 预算限制，分发时不能突破 | 配置与核心预算测试 |
| 订单配置改为 frozen | 可能忽略业务禁令 | 新快照加载后命中 block-frozen，显式拒绝覆盖允许 | 配置测试 |
| Alice 权限被收回但旧委托还在 | 旧任务可能继续执行 | 新快照启用后重新检查当前及祖先权限，阻止新执行 | 配置测试 |
| 审批后订单被别人修改 | 可能基于旧状态退款 | 连接器检查 expected_version，冲突时不退款 | 核心测试 |
| 拒绝审批 | 可能仅改变界面提示 | 未产生退款，演示输出 REJECTED | 交互式演示选择 n |

主流程只自动展示正常协作、审批前拦截、审批后执行和幂等重试；其余场景通过回归测试验证，不会假装在一次成功输出中全部演示过。具体用例见 [配置测试](../../tests/test_configuration.py) 和 [核心测试](../../tests/test_core.py)。

## 7. 运行与读懂输出

在仓库根目录完成安装后运行。Windows PowerShell：

```powershell
.\.venv\Scripts\python.exe -m abloex policy validate config/enterprise.toml
.\.venv\Scripts\python.exe -m demos.business --config config/enterprise.toml --state-dir .abloex_data/shop-demo --interactive
```

macOS/Linux：

```bash
./.venv/bin/python -m abloex policy validate config/enterprise.toml
./.venv/bin/python -m demos.business --config config/enterprise.toml --state-dir .abloex_data/shop-demo --interactive
```

看到动作参数和摘要后输入 y 表示以 Bob 身份模拟批准，n 表示拒绝。**CLI 的同一个操作者在本地演示中扮演多个身份，不是独立的财务登录系统。** 不加 `--interactive` 时程序自动模拟 Bob 批准。真正独立的人类审批需接入相应认证和审批界面。

首次使用全新状态目录、批准后的关键输出：

| 字段 | 预期值 | 说明 |
| --- | --- | --- |
| mode | simulated-business-service | 业务为本地模拟 |
| approval_mode | interactive | 本次由终端交互决定是否批准 |
| blocked_before_approval | APPROVAL_REQUIRED | 第一次执行在退款前被框架拦截 |
| read_result.result | balance=10000、version=1 | 原始订单状态 |
| refund_result | status=SUCCEEDED；refunded=500、balance=9500、version=2 | 一次成功退款 |
| audit_events | 13 | 当前成功主流程的状态变更事件数，不表示记录了所有拒绝尝试 |

幂等校验在代码中比较两次执行返回值，不单独显示第二次余额。它不是两笔各 500 的退款。重复运行整条命令会创建新任务、发起新退款；配置化示例复用原订单，需要全新余额时使用新的状态目录。拒绝审批时 refund_result.status 为 REJECTED，成功分支的余额/事件数不适用。

进一步观察权限场景（将 python 替换为你的虚拟环境路径）：

```sh
python -m abloex policy explain config/enterprise.toml --request config/refund-request.toml
python -m unittest tests.test_configuration -v
python -m unittest tests.test_core.CoreTests.test_resource_version_conflict_has_no_effect tests.test_core.CoreTests.test_shared_business_unit_budget -v
```

explain 应返回 REQUIRE_APPROVAL 和 refund-reviewers；它是离线策略预演，不包含任务/委托余额、真实连接器或已有审批，不能代替 execute 的实际检查。

## 8. 其他示例与这个故事的区别

| 入口 | 演示重点 | 与本案例的区别 |
| --- | --- | --- |
| business + enterprise.toml | 两个 Agent 分工、域/项目/组、独立审批资格 | 本文主线，退款 500 |
| business + personal.toml | 同一权限模型用于个人工作区 | 所有人类身份归 Alice，显式允许本人审批；Agent 仍不能审批 |
| business 不带 --config | 最小 Python Policy/Rule SDK 链路 | 不演示完整目录、Carol 或跨域角色；每次创建新项目 |
| http_gateway + http_client | 跨 HTTP 边界认证、审批和幂等 | Owner 直接读取，只有 Executor 被委托；退款 100，根预算 2 次/100；客户端持有三组凭据模拟审批，不是完整双 Agent 主线 |

HTTP 部署步骤见 [HTTP 安全网关说明](../http_gateway/README_cn.md)。示例网关只注册 executor 为委托目标，未暴露 Carol 或 Reader 的 token。验证它们的权限使用 SDK/配置测试。

## 9. 接入真实业务时需要替换什么

保留任务、委托、动作、审批和执行调用顺序，将 [模拟连接器](connectors.py) 替换为真实订单 API 连接器，将本地身份解析替换为认证后的身份映射。财务审批应来自 Bob 自己的认证会话，而不是由 Agent 或演示脚本持有他的 token。

Agent 应只能访问受控入口，不应继续持有可直接访问订单系统的宽权限凭据。当前 CLI 中宿主、框架、身份和模拟业务都在同一进程，仅验证逻辑控制；恶意同进程代码可以绕过 SDK，不构成独立隔离边界。Docker/kind 不参与本退款流程。

配置变更要经过校验并让服务加载新快照才生效，没有自动热加载。撤销阻止后续分发，不撤回已经完成的退款；不确定外部结果需要对账，不能盲目重试。

代码入口：[编排与角色解析](app.py) · [业务连接器](connectors.py) · [企业配置](../../config/enterprise.toml) · [框架生命周期](../../src/abloex/service.py) · [配置授权实现](../../src/abloex/configuration.py)。
