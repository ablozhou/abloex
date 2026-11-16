# 示例

[English](README.md) | [简体中文](README_cn.md)

在仓库根目录使用虚拟环境 Python 运行。示例与框架源码分开，不包含在 wheel 中。

| 示例 | 演示内容 | 命令 |
| --- | --- | --- |
| [电商退款](business/README_cn.md) | 员工、受委托 Agent 和独立审批 | `python -m demos.business --config config/enterprise.toml --interactive` |
| [安全流水线](security_pipeline/README_cn.md) | 内容检查、字段过滤、策略更新与告警 | `python -m demos.security_pipeline` |
| [虚构钱包攻防](security_attack/README_cn.md) | 不受控与受控工具调用对比 | `python -m demos.security_attack --auto` |
| [HTTP 网关](http_gateway/README_cn.md) | 独立客户端的认证调用 | 配置令牌后运行 `python -m demos.http_gateway` |

业务示例以及缺省流水线/钱包示例均模拟业务效果，不连接模型或支付提供方。HTTP 需 http extra，OTel 控制台导出需 otel extra。钱包示例真实模型调用需显式配置，不属于离线验证范围。
