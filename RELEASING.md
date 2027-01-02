# 核心库发布

```sh
cargo install cargo-bumpp --version '=0.4.1' --locked
cargo install harbor --version '=0.1.4' --locked
cargo harbor plan
```

在干净的 `main` 上运行 `cargo bumpp` 选择版本。核对计划后确认。工具会更新工作区版本和锁文件、签名提交并推送分支与 `v{version}` 标签。只推送分支会运行 [CI](./.github/workflows/ci.yml)，不生成发布包。

19 个公开包统一发版。保留默认的非递归模式，让与工作区同版本的本地依赖跟随升级，私有工具的独立版本保持不变。用 `cargo harbor publish --dry-run` 检查发布顺序。

## 发布配置

仓库 Actions 只需 `INITX_ENV_TOKEN`，它应有私有环境仓库的只读权限。用已配置的 ix 把限定到这 19 个包的 crates.io 发布令牌写入 `synra-core-release` 的 `CARGO_REGISTRY_TOKEN`。在本地已忽略的 `.env` 中填写后执行以下命令。

```sh
ix env push synra-core-release --from .env
```

[标签工作流](./.github/workflows/release.yaml) 先复用 CI，再检查标签与所有公开包的版本。Cargo 一起打包并验证全部功能，让尚未上传的同批依赖也能用于验证。最后由 ix 注入令牌、Harbor 校验并按依赖顺序发布。网络中断后可重跑原标签的失败任务，Harbor 会识别已发布版本。
