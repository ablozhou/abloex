# 贡献与验证

[English](CONTRIBUTING.md) | [简体中文](CONTRIBUTING_cn.md)

使用 Python 3.11+ 和虚拟环境，在仓库根目录执行。未激活环境时，下方 python 在 Windows 替换为 `.\.venv\Scripts\python.exe`，Linux/macOS 替换为 `./.venv/bin/python`。

## 本地检查

```sh
python -m pip install -e '.[http,mcp,langgraph,identity,otel,adk,postgres,test,dev]'
python -m ruff check src tests demos
python -m ruff format --check src tests demos
python -m unittest discover -s tests -v
python -m demos.security_pipeline
python -m demos.security_attack --auto
python -m demos.security_attack --mode naive --auto
python -m pip check
python -m build
```

根目录 README 的核心安装即可运行离线示例。缺少可选依赖时，相应适配器测试会跳过；上方安装命令启用适配器覆盖，但仍不会调用真实 Model Armor 或 IdP。测试本地签发 JWT，调用真实 ADK/OTel SDK，但不发送模型请求。示例应保留在 src/abloex 之外，不进入 wheel。

## 可选集成测试

只对允许测试修改的开发环境设置变量。PowerShell 使用 `$env:NAME = "value"`，bash/zsh 使用 `export NAME="value"`，CMD 使用 `set NAME=value`。

| 变量 | 启用范围 | 资源行为 |
| --- | --- | --- |
| ABLOEX_TEST_IMAGE | 真实 Docker 执行器测试 | 已审查并在本地可用的 SHA-256 固定摘要镜像；只创建/删除测试自己的容器 |
| ABLOEX_K8S_CONTEXT | 本地 Kubernetes 网络验收 | 同时需要固定镜像与 kubectl；创建/删除带唯一标签的命名空间，仅支持本地集群 |
| ABLOEX_TEST_POSTGRES_DSN | PostgreSQL 并发测试 | 专用临时数据库；创建/删除唯一 abloex_test_* schema |

PostgreSQL 单独运行 `python -m unittest tests.test_postgres -v`。测试账户需允许创建/删除测试 schema，不能指向生产数据库，不要把凭据写入源码或提交。

MicroVM 测试使用 mock 验证验收契约，不证明真实 Kata 硬件隔离。NetworkPolicy 测试也不等于实现 Kubernetes 执行器。CI 配置位于 .github/workflows/tests.yml，宣称通过前应检查实际 GitHub 运行结果。

## 代码与文档变更

- 授权、披露、防重放、并发和恢复修改应添加回归测试，保留“不盲目重试”行为。
- 缺省英文与 _cn.md 中文同步，区分实现、本地测试和部署前提。
- 安全观测使用原因码和元数据，不附带原始凭据、提示词或异常消息。
- 示例应虚构且可复现。外部事实引用一手来源，不把 mock 描述为真实事件复盘或生产安全基准。
- PR 说明具体行为变化和相关验证，注明依赖、schema 或策略版本兼容性影响。

## 首次提交 GitHub 前

执行上述检查，并审阅待提交文件。排除 .venv、.abloex_data、.docs、IDE 设置、生成的模拟目录、数据库、密钥、.env、日志和构建产物。.gitignore 已覆盖这些路径，但无法取消其他历史仓库中已经跟踪的文件；仍需检查暂存 diff 是否有凭据或个人信息。

Wheel 应只包含 abloex 与发行元数据，包括完整 Apache-2.0 许可和 NOTICE。运行示例需要仓库 checkout。本文不会创建远程地址、tag、commit 或发布版本。
