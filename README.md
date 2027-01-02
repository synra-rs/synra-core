# synra-core

[版本管理与发布](./RELEASING.md)

Synra 的 Rust 内核，为设备协作和插件执行提供通用能力。
它负责发现、配对、通信、任务与传输、插件安装和授权，让桌面应用、移动端宿主与命令行复用同一套规则。

[使用文档](https://synra-app.dev/zh/guide/introduction) · [插件开发](https://synra-app.dev/zh/plugins/getting-started) · [问题反馈](https://github.com/synra-rs/synra-core/issues)

## 核心能力

- 局域网 UDP 发现、TCP 通信，以及需要接收端明确同意的配对流程。
- 设备、插件、配置和任务的持久化与状态事件。
- 文件分块传输、校验、接收决策与插件同步。
- Wasm 组件运行时、能力检查、执行预算和插件生命周期管理。
- 插件页面资源校验、会话身份与宿主调用契约。
- 注册表与静态索引的包读取、发布者密钥记录、更新判定和签名校验。
- 经过单次授权的输入会话，以及独立的平台适配器。
- 插件作者的创建、构建、验证、签名和打包工具。

核心不依赖 Tauri 或 WebView。需要在没有 UI 时仍然成立的规则由核心维护；
窗口、导航、用户确认界面及具体平台承载由宿主接入。

## 使用方式

| 入口 | 适合谁 |
| --- | --- |
| [Synra 应用](https://github.com/synra-rs/synra) | 希望连接设备、安装和使用插件的用户 |
| `synra-core` 等 workspace 库 | 集成内核的 Rust 宿主开发者 |
| `synra` 与 `synra-daemon` | 需要无界面宿主和本机控制通道的使用者 |
| `synra-plugin` 与 `synra-plugin-sdk` | 编写、构建和校验独立插件的作者 |

## 0.3.1 版本

19 个 Cargo 包统一使用 `0.3.1`，包括 HTTP 客户端、两个测试支持库和插件作者 CLI。
启用 `wasm-runtime` 的宿主请升级到 `0.3.1`。该版本修复了 `0.3.0` 依赖仓库根目录 WIT 文件的构建问题。
这一版扩展了设备权限检查、插件私有文件操作、导航与布局控件。升级时请同步宿主和 SDK，重新构建插件并检查权限声明。
应用和守护进程单独构建，兼容边界见 [STABILITY.md](./STABILITY.md)。

```sh
rustup target add wasm32-unknown-unknown --toolchain 1.99.1
cargo +1.99.1 install synra-plugin-cli --locked --version '=0.3.1'
synra-plugin new @acme/hello --template native --dir hello
```

> 当前设备通信使用明文 TCP。配对和插件能力检查不等同于传输加密或密码学身份认证。

## 相关项目

[原生应用](https://github.com/synra-rs/synra)在 Windows 使用 GPUI，在 Android 通过 UniFFI 连接 Kotlin 和 Compose。两个入口共用 `synra-host`。应用从 crates.io 获取内核，开发插件时按[宿主版本表](https://github.com/synra-rs/synra/blob/main/scripts/native-revisions.ps1)统一 SDK、作者 CLI 和运行时。

[基础插件](https://github.com/synra-rs/synra-plugin-synra)、[热键](https://github.com/synra-rs/synra-plugin-hotkey)、[触控板](https://github.com/synra-rs/synra-plugin-touchpad)和 [Starter](https://github.com/synra-rs/synra-plugin-starter) 各自构建 Wasm 组件。插件可通过 SDK 的 `devices`、`requests` 和 `transfers` 模块管理本地状态。宿主在每次调用时执行能力检查。

开发环境、命令与验证入口见 [CONTRIBUTING.md](./CONTRIBUTING.md)。
设计取舍见[设计文档](https://github.com/synra-rs/design-docs)，调查记录见 [NOTES](./NOTES)。

## 许可

MIT
