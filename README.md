# NCLR Mod Registry

这是 NCLR 原生模组的开放注册中心。项目、版本、审核和撤销记录保存在 GitHub。安装包由 GitHub Releases 分发，网站和 NCLR 客户端都可以直接使用独立的签名索引。初始目录为空，分类已配置。

## 投稿

1. 使用当前 Horizon SDK 构建 `.hmod`，在公开仓库发布固定 tag 的 GitHub Release，并将文件上传为附件。建议在发布仓库启用 [GitHub Immutable Releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)。
2. 用下面的 `inspect-package` 获取包内 ID、版本、Mod API、能力、WASM SHA-512、完整安装包 SHA-256 和字节数。准备分发授权和 SPDX 许可证声明供审核。
3. 新项目创建 `registry/mods/<projectId>/manifest.json`。增加版本时新增 `registry/mods/<projectId>/versions/<version>.json`。项目清单使用 [manifest Schema](schemas/manifest.schema.json)，版本文件使用 [version Schema](schemas/version.schema.json)。`manifest.json` 含 `schemaVersion: 1`，`versions` 来自独立版本文件。
4. 发起 PR。首次注册的 PR 账号应出现在 `maintainers[].githubId`，已有项目以旧清单中的 GitHub 数字用户 ID 为准。仓库维护者审核归属、分发授权、能力使用、目标 NCLR 版本及平台的测试证据。确定的社区 App 身份可代为提交，App 仍须验证发起人的项目权限和分发授权。

`projectId` 是长期稳定的社区标识，`internalId` 是 Horizon 判断安装、依赖及开关状态时使用的包内标识，两者唯一绑定。例如 `touch-controls` 可以对应 `touch_controller`。文件名与文件 URL 的末段一致。已登记的项目身份、版本记录和主附件链接不可改写。同一 SemVer 优先级只登记一个版本。需要换包时发布新版本，紧急下架或版权处理向 `registry/revocations.json` 追加记录。撤销可覆盖整个项目或精确到一个版本，旧元数据留作审计。

媒体地址使用 `https://raw.githubusercontent.com/NativeCraftLauncherRust/NCLR-ModAssets/<40位小写commit>/media/<64位小写SHA-256>.<ext>`。CI 校验 commit 路径、文件名中的哈希、响应字节和图片类型。文件镜像须先通过仓库维护者 review 加入 [可信来源策略](policy/trusted-origins.json)，并提供同一字节内容。初始镜像白名单为空。

## 包和兼容性

Registry v1 接收当前 Horizon API `0.2` 的 ZIP `.hmod` WASM 包，根目录必须有 `horizon-mod.toml` 和 `mod.wasm`，`capabilities` 当前固定为 `registries`。从源码构建的包同时携带 `Cargo.toml` 和 `src/`，由转换工具构建的包使用 `[wasm].built_with`。允许包内 `std` 链接哈希，它对应启动器随构建提供的 WASM 标准库。登记的游戏版本及平台须有对应测试证据。Horizon 会在真实加载时检查标准库和依赖的实际链接、布局及初始化，Registry CI 验证文件结构、哈希、声明一致性和依赖图。

发布策略限于 WASM 包。原生构建、仅数据的包、Java JAR 层叠以及带 `inject` 或 `internals` 清单的包需要独立的协议和审核。安装包传输上限 32 MiB，WASM 上限 64 MiB，ZIP 记录最多 8,192 条，总解压上限 160 MiB。校验器逐条流式读取 ZIP，检查路径、文件类型、实际扩展长度和 CRC，并对 WASM 做静态结构和 Horizon 成员 ABI 检查。静态检查、签名和哈希提供结构、来源及完整性证据。能力声明与兼容性标签须结合人工审核和目标设备测试判断。

## 本地验证

依赖为 Python 3.11、Rust 1.98、Git，以及在线下载检查所需的 curl 8.4 或更新版本。Python 和 Rust 依赖分别由 `requirements.lock` 和 `tools/validator/Cargo.lock` 锁定。

```sh
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r requirements.lock
cargo build --locked --manifest-path tools/validator/Cargo.toml
python -m unittest discover -s tests -v
python scripts/registry.py validate
python scripts/registry.py inspect-package /path/to/authorized-package.hmod
```

提交审查前，可用 `python scripts/registry.py validate --base <固定基线提交SHA> --verify-downloads` 校验新增版本和变更的媒体。省略 `--base` 会核验本地目录中的所有附件。测试自行生成临时样本和临时密钥。

## 静态索引与验证

生产发布目标为独立的 `index` Git 分支。配置并完成首发后，约定的根地址是 [Registry root.json](https://raw.githubusercontent.com/NativeCraftLauncherRust/NCLR-ModRegistry/index/index/root.json)。所有描述符都相对该 `root.json` 所在目录。Workers 可读取普通 JSON，原生客户端可读取 Zstandard 目录和按需详情。完整 wire 格式、字段示例和接入检查见 [Registry v1 wire format](docs/wire-format.md)，各 JSON Schema 位于 `schemas/`。

索引生成使用固定输入、UTF-8、递归排序对象键、紧凑 JSON 和末尾换行，分类、项目、版本和撤销记录由生成器按各自标识排序。Zstandard 使用固定压缩库版本及参数。Ed25519 直接签名信封 `payload` 解码后的字节。客户端在签名校验后读 JSON，并在比较严格路径、大小和 SHA-256 后才使用对象。

客户端需保存上一次已激活的 revision 及 payload SHA-256。同步时整批验证签名、目录和撤销，成功后事务切换。低版本和相同 revision 的不同 payload 均须拒绝。撤销优先于可见性、更新或下载。只有已验证的镜像地址可供客户端尝试，安装前还需按选择的版本核验文件长度、SHA-256 与撤销。生产恢复发布新 revision，保持历史签名状态的单调性。

## GitHub 管理与发布

- `main` 应要求受信任维护者审查、`registry/verified-data` 提交状态、合并前更新分支，并禁止 force push。为 `Registry validation` 单独配置允许 `pull_request_target` 的 Actions 事件策略，或在 `main` 手动运行该工作流并填入 PR 编号。外部 fork 工作流保留只读 token 和执行前审查。只读校验作业运行受信任的基线代码，只通过 Git blob 读取候选元数据，并核对合并对象的双方提交。独立作业只将结果写到候选 head SHA。数据投稿只允许修改 `registry/`，工具链改动由维护者审查，并在受保护的 `main` 重新运行测试。参见 [GitHub Actions 事件策略](https://docs.github.com/en/actions/how-tos/administer/control-workflow-execution)。
- 在独立的 `registry-publish` GitHub Environment 限制部署分支为 `main`，要求获准的审查员。只在受保护的运维环境生成生产 Ed25519 密钥。把未填充 base64url 的原始 32 字节公钥放入环境变量 `REGISTRY_PUBLIC_KEY`，把同种编码的原始 32 字节种子放入环境 Secret `REGISTRY_SIGNING_KEY`。将公钥经独立可信渠道配置到 Worker 和客户端。
- 设置仓库变量 `REGISTRY_STEWARD_GITHUB_IDS` 以授权类目和撤销编辑，`REGISTRY_AUTOMATION_GITHUB_IDS` 仅填写获准的社区 App bot 用户 ID。两者均使用逗号分隔的 GitHub 数字用户 ID。数字 ID 不随用户名改动。
- 首发才将受保护环境变量 `REGISTRY_ALLOW_BOOTSTRAP` 暂时设为 `true`，从 `main` 手动触发 `Publish signed Registry` 并勾选 `bootstrap`。首发完成后关闭该变量。给 `index` 分支禁用删除与 force push，只给经授权的发布角色保留快进写入权限。
- 发布作业从上一个验签的快照比较不可变版本和撤销记录，并重验所有新增 Release 附件、镜像和新增媒体。签名只在预检通过后执行。快照先于本地根切换，再把两者放入一个快进 Git commit。已有快照不会覆盖，公开分支变更由普通 Git 快进规则阻止竞态。网站可定时同步根索引，并在缓存重验时保留上次有效版本。
- 发生部署问题时保留 `index` 分支及全部历史快照。修复 `main` 数据后重跑生产作业。若原仓分支丢失，从可信备份恢复上一次已发布的 `index` tip 后再发布。客户端公钥轮换须经另一次受保护的信任配置，不能通过索引内的字段自我授权。

可用下列命令核对已下载的目录，`REGISTRY_PUBLIC_KEY` 从独立可信渠道取得。

```sh
python scripts/registry.py verify-index /path/to/index
```

浏览者应在可信快照中核对下载地址和撤销；需要临时离线时可保留上次有效快照。v1 只发布完整快照，增量留给后续协议。正式环境启用与验收进度见 [实施进度](docs/progress.md)。
