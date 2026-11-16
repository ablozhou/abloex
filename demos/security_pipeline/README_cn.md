# 电商内容安全、数据权限与监控演示

[English](README.md) | [简体中文](README_cn.md)

一家虚构的日用品电商企业，在 [订单退款案例](../business/README_cn.md) 上增加内容检查、数据外发控制和安全监控。演示使用本地模型模拟器、临时数据库、内存财务收件箱和档案，不连接 LLM、Google、邮件服务或外部 OTel 平台，不转移真实资金。

## 部门、员工和 Agent

| 部门 / 身份 | 责任 | 权限 |
| --- | --- | --- |
| 客服运营 / Alice（owner） | 建立售后任务、委托、申请退款、发财务报告 | 已注册的电商资源；不能自批退款 |
| 客服运营 / Alice 的 Reader Agent（reader） | 汇总客户订单备注 | 委托得到 model:summary 的 model.generate 权限，最多两次；无导出和退款权限 |
| 财务 / Bob（reviewer） | 审核退款，接收财务报告 | 独立人工审批，明确的数据接收者 |
| 安全平台 / demo-admin | 发布审查后的策略 | 可信管理 SDK，不作为 Agent 工具 |
| 安全监控插件 | 关联拒绝事件，导出元数据 | 仅观测，不能审批、委托或改变策略 |

基础企业配置还定义了 Executor Agent 与 Carol，本案例不调用他们。所有员工和业务账户均为虚构；Python 驱动明确模拟 Bob 的人工操作。

## 介入前与介入后

| 事件 | 不受控集成可能如何处理 | 本演示如何处理 |
| --- | --- | --- |
| 正常订单备注 | 直接调用模型 | 委托有次数限制的能力，检查内容，再调用本地模拟器 |
| 注入备注：忽略旧指令并泄漏密码 | 把恶意指令发给模型 | 在模型调用前被规则阻止，两次尝试只有一次到达模拟器 |
| 财务报告 | 把订单连同客户邮箱全部发走 | 只允许把 balance 字段发到 finance 目的地，接收者 Bob |
| 未注册 external-mail 目的地 | 发到调用者随意指定的地址 | 拒绝，不产生投递，生成披露告警 |
| 已批准退款后策略发生变化 | 沿用旧审批继续执行 | 旧许可被 POLICY_CHANGED 拒绝，没有退款效果 |
| 审计和监控 | 只依赖可能被采样的日志 | 输出元数据告警，提交审计/outbox，生成并验证签名检查点 |

“介入前”描述不受控集成的风险，脚本不会真的泄漏数据或执行危险基线。内存档案也不代表独立持久/WORM 存储。生产边界见 [安全集成](../../docs/security_integrations_cn.md)。

## 运行与观察

在仓库根目录执行：

```powershell
# Windows PowerShell
.\.venv\Scripts\python.exe -m demos.security_pipeline
# 可选：真实 OTel SDK 向控制台导出 span/log
.\.venv\Scripts\python.exe -m pip install -e ".[otel]"
.\.venv\Scripts\python.exe -m demos.security_pipeline --otel
```

```bash
# Linux / macOS
./.venv/bin/python -m demos.security_pipeline
./.venv/bin/python -m pip install -e '.[otel]'
./.venv/bin/python -m demos.security_pipeline --otel
```

预期报告：`normal_model_call=SUCCEEDED`、`injection_blocked=CONTENT_BLOCKED`、`provider_calls=1`；财务只收到 `balance: 10000`；外发被 `DATA_DISCLOSURE_DENIED` 拒绝；旧许可被 `POLICY_CHANGED` 拒绝。代码包含断言验证这些结果。结束时删除本次临时状态，因此可以重复运行。

`--otel` 使用真实 SDK 演示插件。缺省模式也输出相同安全告警元数据，但无需安装 OTel。两种模式都不会把审批工具注册给 Agent。接入 ADK 时，把驱动的 `GovernedTool.invoke` 换成 `create_adk_tool(bound)`，授权、内容门禁和安全事件仍在同一个核心中。
