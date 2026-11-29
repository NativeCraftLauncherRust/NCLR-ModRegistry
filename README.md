# NCLR Mod Registry

> 面向 Native Craft Launcher Rust (NCLR) 的开放模组注册、检索与分发协议。

**项目状态：架构提案（Draft / v0.1）**。本 README 描述目标架构，不代表服务、加载器或自动化已实现。具体模组格式、API/ABI 和签名规范需与 NCLR 核心实现共同确定。

## 1. 项目目标

利用 GitHub 的仓库、Releases、Pull Requests 和 Actions 构建低成本、开放、可审计的公益模组社区。NCLR 客户端可以浏览、搜索、筛选、下载、安装及更新模组，无需在初期部署独立数据库、账户系统或常驻 API 服务。

- 注册中心只管理元数据、版本、依赖、审核和可信索引。
- 模组二进制由开发者的 GitHub Releases 或经过批准的镜像分发。
- 客户端通过静态索引和本地数据库完成日常检索，不依赖 GitHub REST API。
- 所有已发布版本可追溯、可校验、可撤销；允许扩展第三方注册中心。

## 2. 整体架构

```mermaid
flowchart TD
    A[模组开发者] --> B[开发者仓库 / GitHub Releases]
    A --> C[提交元数据 PR]
    C --> D[Registry: 自动校验 + 人工审核]
    B --> D
    D --> E[受信任的发布工作流]
    E --> F[签名根索引与不可变快照]
    F --> G[Raw / 静态镜像]
    G --> H[NCLR 客户端]
    B --> H
    H --> I[SQLite / FTS 本地搜索]
    H --> J[依赖解析、哈希校验、安装]
```

| 层 | 职责 | 存储 |
|---|---|---|
| 注册层 | 元数据、版本、审核记录 | 本仓库 `main` 分支 |
| 分发层 | 模组安装包 | 开发者仓库 GitHub Releases |
| 索引层 | 根索引、目录、详情、增量、撤销 | 独立发布分支或静态镜像 |
| 客户端层 | 缓存、搜索、解析、安装 | 本地 SQLite 与文件系统 |

初期仅需 `NativeCraftLauncherRust/NCLR-ModRegistry`。未来可以建立 `NCLR-ModAssets` 供无独立发布仓库的作者使用，以及独立 SDK、社区站点。主仓库 `NCLR` 不承担模组二进制存储。

## 3. 注册仓库目录

```text
NCLR-ModRegistry/
├── README.md
├── registry/
│   ├── mods/
│   │   └── example-mod/
│   │       ├── manifest.json
│   │       ├── icon.webp
│   │       ├── README.md
│   │       └── versions/
│   │           ├── 1.0.0.json
│   │           └── 1.1.0.json
│   ├── categories.json
│   └── revocations.json
├── schemas/
│   ├── manifest.schema.json
│   ├── version.schema.json
│   └── root.schema.json
├── scripts/
│   ├── validate.py
│   └── build_index.py
└── .github/
    ├── workflows/
    │   ├── validate.yml
    │   └── publish.yml
    └── ISSUE_TEMPLATE/
```

上述为规划目录，尚未创建的文件不视为已实现。注册数据按全局唯一模组 ID 分目录；ID 建议为小写 ASCII 字母、数字和连字符，注册后不可改变。维护者通过 PR 审核 ID 归属及转移。旧版本记录原则上不修改，错误或恶意版本采用撤销机制保留审计记录。

### 3.1 模组元数据示例

`registry/mods/example-mod/manifest.json`：

```json
{
  "schema_version": 1,
  "id": "example-mod",
  "name": "Example Mod",
  "summary": "An example NCLR mod.",
  "authors": [{"name": "example", "github": "example"}],
  "categories": ["utility"],
  "license": "MIT",
  "icon": "icon.webp",
  "repository": "https://github.com/example/example-mod",
  "status": "active"
}
```

许可标识示例不代表注册中心或第三方模组的实际许可；投稿者必须拥有相应分发权利。

### 3.2 版本元数据示例

`registry/mods/example-mod/versions/1.1.0.json`：

```json
{
  "schema_version": 1,
  "version": "1.1.0",
  "channel": "stable",
  "game_versions": ["26.1.2"],
  "loader_api": ">=1.0.0 <2.0.0",
  "dependencies": [],
  "conflicts": [],
  "files": [
    {
      "name": "example-mod-1.1.0.nclmod",
      "platforms": ["ios", "ipados"],
      "architectures": ["arm64"],
      "size": 2097152,
      "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
      "urls": ["https://github.com/example/example-mod/releases/download/v1.1.0/example-mod-1.1.0.nclmod"]
    }
  ]
}
```

以上 URL、哈希、扩展名与版本均为占位示例，不可直接用于安装。依赖记录拟包含 `id`、`version`、`required`；冲突记录包含 `id` 和版本约束。模组版本建议使用 SemVer；游戏版本使用 NCLR 支持的明确版本标识，不假设 Minecraft 版本均符合 SemVer。需要原生 ABI 兼容性时额外声明 ABI 版本。不同平台产物逐文件描述，避免将错误的二进制安装到设备。

## 4. 二进制分发

模组安装包应作为固定版本的 GitHub Release 附件发布，不提交到普通 Git 历史，不依赖有保留期限的 Actions Artifacts，也不使用可变的 `latest` 下载地址作为锁定版本来源。建议启用 GitHub immutable releases（可用时）。已发布文件更改时必须创建新版本，不能覆盖原版本。

客户端支持 HTTPS 下载、多镜像、断点续传（源支持时）、重试和限速；全部源使用同一个 SHA-256 和文件长度校验。镜像由审核后的元数据指定。开发者仓库被删除或转为私有时，登记为不可用，禁止静默替换内容；具备再分发授权时可恢复到公共镜像。

## 5. 索引协议

采用三级结构：根索引 → 目录索引 → 单模组详情。源数据与生成物分离，生成物建议放在 `index` 分支或等效静态发布位置，不写入源数据目录。

```text
index/
├── root.json
├── snapshots/
│   └── 108/
│       ├── catalog.json.zst
│       ├── revocations.json
│       └── mods/
│           └── example-mod.json.zst
└── deltas/
    ├── 105-106.json.zst
    ├── 106-107.json.zst
    └── 107-108.json.zst
```

实际路径以发布源 URL 为基准，客户端不可依赖 GitHub 特有路径。

### 5.1 根索引

根索引为唯一频繁请求的入口。签名信封包含 `signed` 和 `signatures`；签名覆盖规范化后的 `signed` 字节（拟使用 RFC 8785 JSON Canonicalization Scheme），不覆盖签名字段自身。

```json
{
  "signed": {
    "schema_version": 1,
    "revision": 108,
    "updated_at": "2026-11-29T12:00:00Z",
    "expires_at": "2026-12-06T12:00:00Z",
    "catalog": {"path": "snapshots/108/catalog.json.zst", "sha256": "<sha256>"},
    "revocations": {"path": "snapshots/108/revocations.json", "sha256": "<sha256>"},
    "deltas": [
      {"from": 107, "to": 108, "path": "deltas/107-108.json.zst", "sha256": "<sha256>"}
    ]
  },
  "signatures": [{"key_id": "registry-2026", "sig": "<base64-ed25519-signature>"}]
}
```

以上为协议示意。客户端内置可信公钥，验证签名、版本单调性及有效期。正常运行不接受低于已信任 revision 的根索引；回滚数据应发布为更高 revision。密钥轮换、紧急失陷处理及可信时间策略需在生产发布前形成规范，推荐借鉴 TUF 的角色分离与阈值签名设计。

### 5.2 目录索引

目录包含 ID、名称、简介、作者、分类、标签、图标、兼容性摘要、时间、详情路径与 SHA-256。客户端下载后即可本地搜索，无需逐个访问开发者仓库。所有详情由目录哈希链保护；图标也应有受信任的哈希或内容地址。

初期完整目录使用 JSON + Zstandard 压缩。按每项约 1 KB 粗估，1,000 个模组约 1 MB，10,000 个约 10 MB（均为压缩前估算）。数据量增大后按 ID 哈希前缀进行确定性分片，并对每个分片记录哈希；优先复用未变化分片。

### 5.3 详情索引

每个模组独立详情文件，保存全部已登记版本、依赖、冲突、更新日志、安装包信息及兼容性声明。仅在打开详情、解析依赖或检测已安装模组更新时按需获取。缓存键使用文件哈希，不使用 URL 作为唯一标识。

### 5.4 增量与一致性

增量文件包含 `from_revision`、`to_revision`、新增/更新条目及删除 ID。客户端只接受与本地 revision 相接且经根索引哈希验证的增量链；合并后验证目标目录规范化内容摘要（正式协议需定义确定性序列化）。缺失、过期、格式不兼容或验证失败时回退到完整快照。采用 SQLite 事务，不允许部分更新覆盖最后一次有效缓存。

发布工作流串行运行：

1. 从已审核的固定 Git commit 读取数据，确定性生成快照。
2. 生成目录、详情、撤销与增量，计算哈希并验证依赖及索引引用。
3. 上传不可变文件，确认目标分发源可访问且校验通过。
4. 在受信任发布环境中签名，并最后更新根索引。
5. 保留足够的历史快照和增量供旧客户端过渡；清理策略必须考虑 CDN 缓存和根索引有效期。

跨镜像缓存不保证同时更新。客户端按签名 revision 和哈希确定一致性，失败则重试或保留旧缓存，不混用不同快照的数据。根索引可采用短缓存与 ETag 条件请求；不可变文件可长缓存。推荐定时刷新有效期，仅在内容变化或安全更新时发布新 revision（续签根索引同样需保持一致的版本规则）。

## 6. NCLR 客户端

建议 Rust 核心统一实现索引同步、查询、依赖求解和下载校验，SwiftUI 或其他平台前端仅调用稳定接口。候选组件：`rusqlite`、SQLite FTS5、`serde`、`zstd`、`sha2`、`ed25519-dalek`、`semver`，最终依赖需检查现有构建环境。

| 数据表 | 用途 |
|---|---|
| `mods` / `mods_fts` | 模组列表、搜索索引 |
| `mod_versions` | 按需缓存版本详情 |
| `dependencies` / `conflicts` | 依赖解析 |
| `installed_mods` | 已安装版本、哈希与来源 |
| `download_tasks` | 下载进度、断点信息 |
| `revoked_versions` | 安全撤销记录 |
| `sync_state` | revision、索引哈希、同步状态 |

搜索支持离线、作者、分类、兼容性过滤；中文采用经过验证的分词或子串检索方案。下载前解析依赖、检查冲突和平台兼容性；使用临时目录下载，完成大小与哈希校验后原子安装。生成锁定文件记录模组 ID、版本、哈希及注册中心身份。下载失败或安装失败时保留旧版本，禁止半安装状态。

启动或打开社区时条件刷新根索引，普通浏览不访问 REST API；已安装模组详情批量按需获取并限制并发。离线时允许浏览可信缓存；根索引或撤销数据过期时显示状态并阻止不安全的新安装，已安装模组如何处理需由客户端安全策略定义。

## 7. 投稿与治理

开发者在自己的仓库发布模组后 Fork 本仓库、提交新增或更新元数据的 PR。自动检查 JSON Schema、ID 归属、路径安全、许可证声明、URL、文件大小/哈希、版本重复、依赖有效性；维护者审核发布权利与安全风险后合并。后续每个版本同样验证，不因作者已审核而自动信任新文件。

外部 PR 工作流只能读取所需数据，不执行投稿者脚本，不接触签名密钥或写入令牌。网络检查限制 URL 协议、目标域、重定向及下载大小，防止 SSRF 与资源耗尽。受信任发布工作流仅在合并后触发，使用固定版本的依赖和最小权限，签名密钥放在受保护环境中。

举报、下架、版权申诉和开发者归属转移通过 Issue/维护者流程处理。安全漏洞优先使用私密报告渠道；撤销记录可定位模组、版本或哈希，并说明原因。客户端应提示用户，不静默删除用户数据。第三方模组授权由各自作者决定；注册中心数据与代码的许可证须另行确定，未确定前不声称已采用某开源许可证。

## 8. 安全与平台约束

签名证明索引由受信任发布者发布，哈希证明下载内容与索引一致；两者都不证明模组代码安全。生产版必须设计加载器权限、文件/网络能力限制、隔离机制及资源预算。安装包解析应防范路径穿越、符号链接、压缩炸弹和恶意文件结构。

NCLR 是独立 Rust 实现，不默认兼容 Fabric/Forge，也不意味着 iOS 可自由加载下载的原生二进制。iOS/iPadOS 代码签名、动态代码与分发政策必须独立验证；优先采用实际加载器允许且可安全解释/执行的模组形式。不要通过索引协议承诺尚不存在的运行能力。

## 9. 社区能力及规模化

初期通过 GitHub Issues / Discussions（启用后）实现反馈、讨论与举报；收藏、安装状态和更新提醒存本地。定期由受信任任务汇总 Release 附件下载计数，可生成热度榜，但它不是独立用户数或成功安装数。评价系统、用户账户、站内评论和国内镜像留待后续。

支持多个静态索引源与文件镜像，所有镜像均使用相同哈希验证；不将 GitHub Pages 当作大型文件 CDN。中国大陆访问 GitHub 的可用性不作保证，后续可增加获得授权的对象存储镜像（如 R2），根据带宽和成本评估。

## 10. GitHub 限制与成本

公开仓库与标准公开仓库 Actions 运行器可作为低成本起点，但需符合 GitHub 政策，不能保证无限免费运营。

- Releases：每个附件小于 2 GiB，每个 Release 最多 1,000 个附件；官方未列出每个 Release 总大小或带宽配额，但仍适用平台政策。
- Pages：发布站点最大 1 GB，月带宽软限制 100 GB；仅建议用于元数据及静态网页。
- REST API：未认证基础额度通常为每小时 60 次；客户端不直接依赖 API 做检索，运营任务使用缓存及退避。
- 普通 Git：避免大二进制、频繁累积索引历史；生成物保留与清理需独立规划。

官方参考：[Releases](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases) · [Pages limits](https://docs.github.com/en/pages/getting-started-with-github-pages/github-pages-limits) · [REST API rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api) · [Immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases) · [Repository limits](https://docs.github.com/en/repositories/creating-and-managing-repositories/repository-limits)

## 11. 实施路线

- [ ] 确认 NCLR 实际模组加载器格式、API/ABI、支持平台和许可证。
- [ ] 建立注册目录、JSON Schema、示例模组与投稿规范。
- [ ] 实现 PR 校验、确定性完整索引生成及测试。
- [ ] 建立签名密钥管理、撤销机制与原子发布流程。
- [ ] 实现 NCLR 客户端索引同步、本地搜索、兼容性判断和安全安装。
- [ ] 实现增量索引、分片、依赖求解、锁定文件和镜像切换。
- [ ] 扩展开发者工具、社区网站和可选对象存储镜像。

MVP 优先完整索引，不要求一开始就实现分片或增量；但必须在正式公开安装功能前完成签名验证、版本哈希、撤销和安全安装。建议先以测试模组验证端到端流程，再开放投稿。

## 12. 项目链接

- NCLR: https://github.com/NativeCraftLauncherRust/NCLR
- GitHub Organization: https://github.com/NativeCraftLauncherRust
- Registry 目标地址: https://github.com/NativeCraftLauncherRust/NCLR-ModRegistry

---

本提案中的名称、JSON 字段、`.nclmod` 扩展名、示例路径与发布方式尚非最终协议。欢迎通过 PR 讨论并共同完善架构。
