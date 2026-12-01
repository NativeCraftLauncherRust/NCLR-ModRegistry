# Registry 实施进度

更新于 2026-12-02。

| 项目 | 当前证据 |
| --- | --- |
| 上游和加载器调查 | Registry 从 `1095394` 克隆并完整读取原始提案。按 NCLR `e6a243d` 工作树和本地 Horizon `horizon-mod-package` 的实际实现制定 `.hmod` 格式。 |
| 协议和数据 | 10 份 Draft 2020-12 JSON Schema，已核对共享 wire 格式。初始 Registry 有分类和空撤销清单，正式项目为 0。 |
| 包和投稿 | `wasm_smoke.hmod` 和 `touch_controller.hmod` 都通过本机只读结构、哈希和 WASM 静态校验。测试覆盖包路径、符号链接、压缩限额、签名数据篡改、归属、不可变版本、依赖与撤销。 |
| 签名和发布 | 临时密钥本地验签通过。Node Web Crypto 独立核对 Ed25519 和普通目录描述符。用本地裸 Git 仓库完成 revision 1 首发和 revision 2 快进，保留了 revision 1。 |
| 自动化 | 两个 GitHub Actions 工作流通过 `actionlint`。托管 GitHub runner、PR 状态写回及首次生产发布待验收。 |
| 线上附件 | 公开 NCLR Releases 的已列附件中没有 `.hmod`。本机网络将 GitHub 域名解析到 `198.18.0.0/15`，受限下载器按规则拒绝。附件字节、哈希和包一致性通过离线测试，真实 `.hmod` Release 的下载验证待执行。 |
| 生产启用 | 远端写入待授权。需配置 `registry-publish` 环境、生产签名密钥、公钥、分支规则和审核身份，再由批准的 `main` 首发。 |
