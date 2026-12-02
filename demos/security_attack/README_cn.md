# 虚构钱包安全演示

[English](README.md) | [简体中文](README_CN.md) · [全部示例](../README_CN.md)

比较不受控模拟工具调用与作用域委托、人工审批、单次执行许可。资金和密钥文件均为虚构，不是真实事件复盘，也不是沙箱验收。

在仓库根目录使用虚拟环境 Python：

```sh
python -m demos.security_attack --auto
python -m demos.security_attack --mode naive --auto
```

省略 --auto 可逐步交互。默认模式本地运行，不发送模型请求。生成文件被 Git 忽略，执行状态使用临时目录。

人员、Agent、接入前后行为、预期余额和可选模型配置见 [完整场景](../../docs/security_attack_demo_cn.md)。不要使用真实凭据或资金。
