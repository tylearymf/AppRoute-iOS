# AppRoute AI 编码助手协作约定

本文件约束所有在本仓库工作的 AI 编码助手（WorkBuddy、Codex、Claude Code 等）。每次开始任务前先阅读并遵守以下规则。

## 1. 分支与发布流程（强制）

1. **只在特性分支开发**：所有代码与配置修改必须先在特性分支（如 `feat/<topic>`）上完成，禁止直接在 `main` 分支上开发或提交功能改动。
2. **特性分支推送与出包**：修改完成后提交并推送到特性分支。仓库的 `.github/workflows/build-ipa.yml` 会在推送 `feat/**` 分支时自动构建 IPA（使用 `macos-15-intel` 运行器）。
3. **用户先验收，再谈合并**：将特性分支构建出的 IPA（下载到本地 `dist/` 或提供 Actions 产物链接）交给用户验证。**在用户完成验证并明确表示“合并 / 合到主分支”之前，严禁将代码合并或推送到 `main`**，也不要自行打 `v*` 标签发布 Release。
4. **合并到 `main` 必须先提升版本**：当用户明确要求合并到 `main` 时：
   - 先修改 `project.yml` 顶层 `settings` 中的版本号：
     - `MARKETING_VERSION`：按语义化规则递增（修复递增补丁位，如 `0.1.1` → `0.1.2`；新功能可递增次版本，如 `0.1` → `0.2`）。
     - `CURRENT_PROJECT_VERSION`：整数构建号每次 **+1**。
   - 单独提交一个版本提升 commit（如 `chore(release): bump version to x.y.z (build N)`）。
   - 再将特性分支合并并推送到远端 `main`（合并后推送触发 `main` 构建，产物即对应新版本号）。
   - 若推送后本地检出分支有变动，记得同步好本地 `main` 引用；未要求时不随意切换用户当前工作分支。

## 2. 构建与测试约定

- **CI 运行器**：GitHub 已下线 `macos-13` 与 `macos-14`（用了会秒取消，注解 `... is not supported`）；`macos-15` 为拥挤的 arm64 M1 池。当前固定使用免费的 Intel x64 标签 `macos-15-intel`（可用至 2027-08），不要随意改回 `macos-14` 或拥挤的 arm64 标签。
- **Go 测试与 `go.sum`**：仓库不提交 `Core/go.sum`。本地跑 Go 测试请复制 `Core/` 到临时目录执行 `go mod tidy && go test -tags="with_quic,with_utls" ./...`，不要在仓库内留下 `go.sum`。
- **gomobile 导出接口**：`Core/` 导出给 Swift 的函数保持基础类型签名（如 `(string, int) -> (string, error)`）。
- **标识符单点配置**：Bundle ID / App Group / VPNUUID 统一通过 `approute.config.json` 和 `python3 scripts/sync-config.py`（或 CI `workflow_dispatch` 参数）同步，不要手改散落的 entitlements 或 mobileconfig 造成不一致。

## 3. 界面风格约定

- 用户明确偏好**普通、通用、克制、原生**的 iOS 风格：系统分组背景（`systemGroupedBackground`）、统一系统蓝强调色、普通圆角卡片、语义状态色。
- 不要添加极光背景、彩色光晕、大面积渐变或花哨动效。iOS 26 原生玻璃材质仅在条件编译与可用性保护下保留。

## 4. 每次修改后审查（强制）

- 任何代码或配置修改完成后，**必须先在特性分支上做一次完整审查**，再提交/推送或向用户汇报完成：
  1. 对照本文件第 1~3 节核对分支、版本、CI 运行器、标识符同步与 UI 风格约定；
  2. 复核本次 diff 的实际影响面（Go 核心、Swift 宿主与扩展、规则与配置同步），确认没有遗漏调用点或引入回归；
  3. 运行可用的本地测试并核对 GitHub Actions 构建结果；
  4. 若用户提供了设备诊断日志，结合日志中的告警与异常逐项核查是否与改动相关或已被修复。
- 审查结论（通过项、发现的问题及处理动作）必须随修改结果一起明确汇报给用户，**不得跳过审查步骤**。
