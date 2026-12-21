# dsh-plugin-sentry

[English](README.md) | 中文

**装 DeepSeek Harness 插件之前，先审计它。**

dsh 插件生态涨得比任何人审得都快。装插件就是跑别人的代码：安装脚本在沙箱外执行，工具插件能读文件、起进程、联网。`dsh-plugin-sentry` 在**不执行目标代码**的前提下静态扫描插件，给出风险评级、权限清单和逐行证据，十秒判断值不值得细看。

![审计报告](assets/report.png)

## 查什么

- **凭据访问**：`~/.ssh`、云凭据文件、浏览器存储、`.env`
- **下载即执行**：`curl … | shell`、fetch 后 eval、远程 `import()`
- **安装脚本**：`preinstall` / `postinstall` / `prepare`
- **进程与动态代码**：`child_process`、`eval`、`new Function`、`vm`
- **环境变量外发**：env 流向网络
- **网络面**：所有引用域名、一次性 TLD、WebSocket
- **文件系统**：读写删、跨 `$HOME` 写入
- **混淆**：base64 大块、十六进制转义打包、压缩长行、`_0x…` 标识符
- **供应链**：缺 manifest/许可证、未锁定或 git/file 依赖、依赖树过大
- **权限诚实度**：声明的 `dsh.permissions` 与实际行为是否相符

输出：**A–F** 评级（0–100 分）、各严重度计数、检测到的权限、引用域名、每条发现的 `文件:行` 证据（片段中的密钥会脱敏）。

## 安装

作为 DeepSeek Harness 插件（新增 `plugin_audit`、`plugin_audit_report` 两个工具）：

```sh
dsh plugin --profile web add dsh-plugin-sentry
# 或直接从 GitHub：
dsh plugin --profile web add github:zhiyi799/dsh-plugin-sentry
```

然后对 agent 说一句：「装之前先审计一下 `github:someone/dsh-cool-plugin`」。

## CLI

克隆本仓后直接跑（零依赖，Node ≥ 18）：

```sh
git clone https://github.com/zhiyi799/dsh-plugin-sentry.git
cd dsh-plugin-sentry
node bin/sentry.mjs ./some-plugin
node bin/sentry.mjs dsh-some-plugin@1.2.0 --html report.html
node bin/sentry.mjs github:someone/dsh-plugin --fail-on B   # CI 门禁：低于 B 退出码 2
node bin/sentry.mjs ./some-plugin --json
```

远程目标以**禁用安装脚本**方式拉取（`npm pack --ignore-scripts` / 浅克隆），扫描后删除。目标代码永不执行。

## 评分

每条规则按命中扣分并设单规则上限：正经工具起一个已知命令不会被清零，而凭据+外发+安装脚本叠加直接沉到 F。A ≥ 90，B ≥ 75，C ≥ 60，D ≥ 40，以下 F。

## 局限

静态启发式是烟雾报警器，不是安全证明：行级模式可被绕过（字符串拼接、间接调用、运行时拼装），也会对扫描器/安全工具误报；测试目录与文档跳过行为规则；干净评级只代表没发现已知危险模式——装什么都请扫一眼源码，git 安装请锁定 commit。

## 开发

零运行时依赖，Node ≥ 18。

```sh
npm test
npm run audit:self
```

## 许可证

MIT
