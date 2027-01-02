# 核心库发布

```sh
cargo install cargo-bumpp --version '=0.4.1' --locked
cargo install harbor --version '=0.1.4' --locked
cargo harbor plan
```

在干净的 `main` 上选择版本。插件测试样例有独立锁文件，先更新两份锁文件，再提交和打标签。

```sh
cargo bumpp --no-commit --no-tag --no-push
cargo update --workspace --manifest-path crates/synra-plugin-sdk/tests/guest/Cargo.toml
cargo build --locked --manifest-path crates/synra-plugin-sdk/tests/guest/Cargo.toml --target wasm32-unknown-unknown --release --target-dir target/sdk-guest
```

同步 README.md、CRATES.md 和 STABILITY.md 中的当前版本，核对差异和发布计划。签名提交后为同一提交创建签名标签 `v{version}`，将分支与标签一起推送。只推送分支会运行 [CI](./.github/workflows/ci.yml)，不生成发布包。

19 个公开包统一发版。保留默认的非递归模式，让与工作区同版本的本地依赖跟随升级，私有工具的独立版本保持不变。

Harbor 0.1.4 的默认计划忽略开发依赖。Cargo 上传单个包时仍会解析打包后保留的开发依赖，例如 `synra-ipc` 需要先发布 `synra-registry`。标签工作流从每个归档内的 Cargo.toml 计算完整顺序，在获取令牌前交给 Harbor 校验。手动预演时使用该步骤输出的顺序运行 `cargo harbor publish --dry-run --order "$order"`。

## 发布配置

仓库 Actions 只需 `INITX_ENV_TOKEN`，它应有私有环境仓库的只读权限。用已配置的 ix 把限定到这 19 个包的 crates.io 发布令牌写入 `synra-core-release` 的 `CARGO_REGISTRY_TOKEN`。在本地已忽略的 `.env` 中填写后执行以下命令。

```sh
ix env push synra-core-release --from .env
```

[标签工作流](./.github/workflows/release.yaml) 先复用 CI，再检查标签与所有公开包的版本。Cargo 一起打包并验证全部功能，让尚未上传的同批依赖也能用于验证。最后由 ix 注入令牌、Harbor 校验并按依赖顺序发布。网络中断后可重跑原标签的失败任务，Harbor 会识别已发布版本。
