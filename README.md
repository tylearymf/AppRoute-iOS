# AppRoute-iOS

简体中文 | [English](README.en.md)

基于 iOS 官方 `NEPacketTunnelProvider`（Per-App Packet Tunnel VPN，享有 50 MB 扩展内存预算）与内嵌 `gVisor` + `sing-box` Go 内核的**按应用（Bundle ID）多节点分流**工具。

不同 App（如 Safari、Chrome、Edge、Telegram、YouTube、ChatGPT 等）可以各自绑定不同的代理节点，并独立选择 **直连**、**规则分流** 或 **全部代理**；未开启独立开关或未配置规则的应用流量按 **默认回退策略** 转发（默认 `DIRECT` 直连，也可指向指定代理节点或本机其他 VPN 端口）。

---

## 核心特性

- **按应用（Bundle ID）独立分流与三模式切换**：为每个 App 单独指定出站节点，并独立选择 **直连（`DIRECT`）**、**规则分流（`RULE`）** 或 **全部代理（`GLOBAL`）**；支持配置全局 **默认回退策略**。
- **内置小火箭分流规则集（`.conf`）**：离线内置 `sr_top500_whitelist` 白名单与 `GEOIP,CN`，支持在线一键同步常用规则、导入自定义 Shadowrocket / Surge `.conf` 链接/文件/文本，并自动展开远程 `RULE-SET`。
- **AppRoute 总开关与待机直连透传**：全新安装默认关闭总开关，开启后才启动 `sing-box` 并接管分流；关闭时进入**待机直连**——停止 `sing-box` 核心并断开旧连接，保持 VPN 隧道与系统按需连接原样，由扩展对绑定 App 做纯直连透传，避免因 MDM 锁定按需连接导致关闭后断网。如需彻底退出 VPN 改用其他 VPN，可在 iPhone「设置 → VPN」中手动断开 AppRoute。
- **内嵌 `gVisor` + `sing-box` 核心与进程内 TCP/UDP/DNS 转发**：通过 `gomobile` 将 `gVisor` 用户态协议栈与 `sing-box`（v1.11）静态编译为 `AppRouteCore.xcframework`，启用 30MB 内存软上限与严格 GC 以稳定运行在 iOS `NEPacketTunnelProvider` 50MB 内存限制内；支持按 `NEPacket.metadata.sourceAppSigningIdentifier` 识别来源 App 的多节点直拨、进程内分流 DNS 与 TLS SNI / HTTP Host 嗅探，默认拦截代理流量 UDP 443（发送 ICMP Port Unreachable 使 QUIC 毫秒级回退到 TCP 走代理）。
- **多协议、多订阅与健康管理**：支持 Clash YAML、Base64 订阅及单条/批量分享链接（`VLESS`、`Trojan`、`VMess`、`Shadowsocks`、`Hysteria2`、`SOCKS5`、`HTTP`），支持手动添加 SOCKS5 / HTTP 节点与一键 TCP 握手测速；支持多订阅独立更新、`subscription-userinfo` 套餐用量与到期提醒、伪节点过滤、端点去重、前台 24 小时自动刷新及节点数异常暴跌保护确认。
- **本机 VPN 端口扫描协同**：支持扫描 `127.0.0.1` 的 `1~65535` 端口（自动跳过内嵌 `10808` 端口）并实测 Google `generate_204` 连通性，一键添加本机已有 VPN 代理端口并设为默认回退节点。
- **热更新与存量连接断开**：切换某个 App 的模式或出站节点后，主 App 通过 `sendProviderMessage` 通知扩展重载配置并主动断开该 App 旧连接，新策略秒级生效。
- **出口分身与流量统计**：为已启用的 App 展示绑定策略与累计上下行流量，支持节点维度流量汇总；可在扩展内经真实 `sing-box` 出站发起 HTTPS 出口探测（`ipwho.is`），返回真实出口 IP、国家/城市与请求延迟。
- **标识符单点配置与内置诊断**：只需在 `approute.config.json` 修改一次（或在 GitHub Actions 手动构建时填入参数），构建脚本会自动同步工程配置、Entitlements 与 MDM 描述文件；内置签名自检、扩展状态检测与实时拦截日志。

---

## 使用前需要准备什么

在开始构建和部署前，请确认你已准备好以下全部条件：

| 必需项 | 说明 |
| --- | --- |
| **iOS 设备** | **iOS 17.0 及以上真机**（Xcode 模拟器无法完整运行 `NEPacketTunnelProvider`）。 |
| **开发者证书与描述文件** | 必须为**主 App** 与 **`AppRouteProxy.appex`** 分别准备**显式 App ID**（⚠️ **不能使用通配符 `*` 描述文件**），且两者均需开启以下两项 Entitlements 并重新生成描述文件：<br>1. `com.apple.developer.networking.networkextension`（包含 `packet-tunnel-provider`）<br>2. `com.apple.security.application-groups`（绑定**同一个** App Group ID）<br>⚠️ 免费个人 Apple ID 证书**不包含** `packet-tunnel-provider` 权限，需要付费 Apple Developer 账号或具备对应 NetworkExtension 权限的签名证书。 |
| **MDM 管理平台** | Apple 限制按应用 Per-App VPN 必须通过 MDM 下发 `com.apple.vpn.managed.applayer`（`ProviderType = packet-tunnel`）配置描述文件，并将目标 App 作为受管应用绑定到同一个 `VPNUUID`。<br>推荐使用 **[ManageEngine Mobile Device Manager Plus Cloud](https://www.manageengine.com/mobile-device-management/free-mdm-software.html)**（云端版，25 台设备以内永久免费，无需自建服务器；配置 APNs 推送证书只需普通免费 Apple ID，有效期 1 年）。 |
| **代理节点 / 订阅** | 至少一个可用的订阅链接（Clash YAML / Base64）、节点分享链接（VLESS / Trojan / VMess / SS / Hysteria2 / SOCKS5 / HTTP），或本机已开启的本地代理端口。 |
| **构建环境（二选一）** | - **方式 A（推荐，无需 Mac）**：使用本仓库自带的 GitHub Actions 云端自动构建未签名 IPA。<br>- **方式 B（本地 macOS）**：Xcode 16+、Go 1.24+、Python 3、`xcodegen`、`gomobile`。 |

---

## 完整使用步骤

### 第 1 步：单点配置你的 Bundle ID 与 App Group

仓库的所有标识符统一由根目录的 [`approute.config.json`](approute.config.json) 管理：

```json
{
  "mainBundleId": "com.approute.ios",
  "proxyBundleId": "com.approute.ios.proxy",
  "appGroupId": "group.com.approute.ios",
  "vpnUUID": "F1E2D3C4-AAAA-4BBB-8CCC-DDDDEEEEFFFF"
}
```

#### 各字段含义与获取方式

| 字段 | 作用 | 怎么获取 / 怎么填 |
| --- | --- | --- |
| **`mainBundleId`** | 主 App 的 Bundle ID | 填写你在 [Apple Developer Portal](https://developer.apple.com/account/resources/identifiers/list)（或签名描述文件）中为**主 App** 创建的显式 Bundle ID（如 `com.yourname.approute`），该 App ID 需开启 **Network Extensions** 与 **App Groups** 权限。 |
| **`proxyBundleId`** | 代理扩展（`AppRouteProxy.appex`）的 Bundle ID | 填写为**网络扩展**创建的独立显式 Bundle ID，必须以 `mainBundleId.` 为前缀（通常为 `<mainBundleId>.proxy`，如 `com.yourname.approute.proxy`），同样需开启 **Network Extensions** 与 **App Groups** 权限。 |
| **`appGroupId`** | 主 App 与代理扩展共享配置、流量和日志的容器 ID | **必须以 `group.` 开头**（如 `group.com.yourname.approute`）：<br>1. **自有开发者账号**：登录 [Apple Developer → Identifiers → App Groups](https://developer.apple.com/account/resources/identifiers/list/applicationGroup) 新建 Group ID，再分别进入主 App 和扩展的 App ID 勾选 **App Groups** 并绑定这同一个 Group ID，最后**重新生成**两个描述文件。<br>2. **现成签名证书/描述文件**：查看 `.mobileprovision` 中的 `com.apple.security.application-groups` 字段并原样填入（主 App 与扩展必须一致）。 |
| **`vpnUUID`** | MDM 中将 Per-App VPN 配置与受管 App 绑定的唯一标识（**不会写死在 App 或扩展包内**，仅用于 `.mobileconfig`） | 标准 UUID 格式：<br>1. 第 4 步使用 **ManageEngine 原生 Per-App VPN 表单** 时，ManageEngine 会自动管理关联关系，**此项保持默认值即可**。<br>2. 若使用其他 MDM 并上传构建产物中的 `AppRoute-PerAppVPN.mobileconfig`，可保持默认值，或通过 `uuidgen` 生成新的大写 UUID。 |

- **不想修改仓库文件？** 使用第 2 步的 GitHub Actions **Run workflow** 时，可以直接在网页表单中填入 `main_bundle_id`、`proxy_bundle_id`（若扩展后缀不是 `.proxy` 务必填写）、`app_group_id` 进行临时覆盖，不污染仓库配置。
- **自动同步机制**：运行 `python3 scripts/sync-config.py`（GitHub Actions 会在构建前自动执行）会自动同步更新 `project.yml`、`AppRoute.entitlements`、`AppRouteProxy.entitlements` 以及 `mdm/AppRoute-PerAppVPN.mobileconfig`。

---

### 第 2 步：构建未签名 IPA 与 MDM 描述文件

#### 方式 A：GitHub Actions 云端构建 / Release 下载（推荐）

1. **最稳妥（推荐）**：Fork 或推送本仓库到你的 GitHub 账号下，进入 **Actions** → **Build iOS IPA** → 点击 **Run workflow**，直接填写你的 `main_bundle_id`、`proxy_bundle_id`（如果扩展后缀不是 `.proxy`）和 `app_group_id`，云端会为你编译一份 Entitlements 完全匹配的未签名包。
2. **快速体验**：也可以直接在仓库 **Releases** 页面下载最新公版 `AppRoute-unsigned.ipa`（推送 `v*` 标签如 `v0.1` 时会自动发布 Release），重签注意事项见第 3 步。
3. 构建完成后，在产物（`AppRoute-unsigned-ipa`）或 Release 附件中可同时获得：
   - `AppRoute-unsigned.ipa`（未签名安装包）
   - `AppRoute-PerAppVPN.mobileconfig`（已同步好 Bundle ID 与 `VPNUUID` 的 MDM 描述文件，供非 ManageEngine 的 MDM 使用）

#### 方式 B：本地 macOS 构建

```bash
# 1. 根据 approute.config.json 同步工程配置、Entitlements 和 MDM 描述文件
python3 scripts/sync-config.py

# 2. 安装 gomobile/gobind 并编译 sing-box Go 核心为 xcframework（适配 Go 1.24）
go install golang.org/x/mobile/cmd/gomobile@latest
go install golang.org/x/mobile/cmd/gobind@latest
export PATH="$PATH:$(go env GOPATH)/bin"
cd Core
go mod tidy
go get -tool golang.org/x/mobile/cmd/gobind@latest
go get golang.org/x/mobile/bind@latest
gomobile init
gomobile bind -target=ios/arm64 -iosversion=17.0 -tags="with_quic,with_utls,with_gvisor" -ldflags="-s -w" -o AppRouteCore.xcframework .
cd ..

# 3. 生成 Xcode 工程并打开
brew install xcodegen
xcodegen generate
open AppRoute.xcodeproj
```

> 说明：执行 `go get` 会临时更新 `Core/go.mod` / `Core/go.sum` 以满足 `gomobile bind` 的 Go 1.24 构建要求，无需提交该变更。

在 Xcode 中为主 App（`AppRoute`）与扩展（`AppRouteProxy`）分别选择对应的 Signing Team 与 Provisioning Profile 后直接编译安装到真机即可。

---

### 第 3 步：签名安装并先做基础自检（先抄录真实 ID 再配 MDM）

1. **签名并安装（云端 IPA 路径）**：
   - 使用支持同时签主 App 与 App Extension 的签名工具对 `AppRoute-unsigned.ipa` 签名：
     - 主 App 使用主 Bundle ID 对应的描述文件；
     - `PlugIns/AppRouteProxy.appex` 使用扩展 Bundle ID 对应的描述文件；
     - ⚠️ **切勿勾选“移除插件 / Remove PlugIns”**，否则代理扩展会被删除。
   - 将签名后的 IPA 安装到 iPhone。

> **💡 关于直接重签公版 IPA 的前提**：
> - `Shared/AppRouteConfig.swift` 在运行时会优先从签名包内的 `embedded.mobileprovision` 读取真实 App Group 与主/扩展 Bundle ID。
> - 但公版 IPA 内部已带有默认 Entitlements（`group.com.approute.ios`），**仅当你的签名工具能同时做到 ① 保留 `PlugIns/`、② 为 `.appex` 绑定扩展描述文件、③ 将主 App 和扩展二进制签名里的 `com.apple.security.application-groups` 重写为描述文件里同一个 Group ID** 时，才可以直接改 Bundle ID 重签免编译。
> - 如果重签后无法安装，或下方的自检提示 `App Group 共享：失败 ❌`，请改用第 2 步方式 A 的 **GitHub Actions `Run workflow`** 填入你的标识符现编一份专属 IPA。

2. **首次打开 App 做基础自检并记录 ID**：
   - 打开 iPhone 上的 **AppRoute**，在底部 **「概览」** 页点击**右上角滑块图标（诊断与高级设置）**，或直接点击主卡片上的 **「查看环境自检与接入指引」**。
   - 确认以下两项均为绿色通过：
     - **内嵌扩展 (`.appex`)**：`已保留 ✅`
     - **App Group 共享**：`正常 ✅`
   - **顺手记下界面显示的真实 `主 Bundle ID` 与 `扩展 Bundle ID`**（第 4.4 步配置 MDM 时直接对照填写，可避免 90% 的不匹配问题）。此时主页状态徽章显示 **「待配置 MDM」** 属于正常现象。

---

### 第 4 步：使用 ManageEngine MDM 下发 Per-App VPN

推荐使用 **[ManageEngine Mobile Device Manager Plus Cloud](https://www.manageengine.com/mobile-device-management/free-mdm-software.html)**（25 台设备以内永久免费，首次注册自带 30 天企业版试用，到期后自动转为免费版，不会失效）。

#### 4.1 注册账号与配置 APNs 证书
1. 前往 [ManageEngine Mobile Device Manager Plus 免费版页面](https://www.manageengine.com/mobile-device-management/free-mdm-software.html) 注册并登录 Cloud 控制台。
2. 进入 **Enrollment → Apple → APNs Certificate**，按指引下载 CSR 文件。
3. 使用**任意普通 Apple ID**（不需要付费开发者账号）登录 [Apple Push Certificates Portal](https://identity.apple.com/pushcert/)，上传 CSR 并下载生成的 `.pem` 推送证书（有效期 1 年，到期前续期即可）。
4. 回到 ManageEngine 上传该 `.pem` 证书，完成 iOS 设备管理初始化。

#### 4.2 将 iPhone 录入（Enroll）到 ManageEngine
1. 在控制台进入 **Enrollment → Devices → Enroll Device → iOS / iPadOS**，发送邀请链接到邮箱（或直接扫码）。
2. 在 iPhone 的 Safari 中打开邀请链接，下载 MDM 描述文件。
3. 打开 iPhone **设置 → 通用 → VPN 与设备管理**，安装 ManageEngine MDM 描述文件并信任。
4. 回到 ManageEngine 控制台 **Device Management → Devices**，确认你的 iPhone 状态为 **Managed**。

#### 4.3 在 ManageEngine 中添加需要分流的目标 App（App Repository）
> **注意**：
> - iOS 仅对“受管应用（Managed App）”且绑定了 Per-App VPN 的 App 触发 `NEPacketTunnelProvider` 拦截。
> - **Safari 是系统内置应用，无法在 App Repository 中搜索添加**；Safari 的分流仅由第 4.4 步的 **`Safari Domains`** 控制，且只对其中列出的域名生效。

1. 进入 **Device Management → App Repository → Add App → Apple Store App**。
2. 搜索并逐个添加需要独立分流的 App（如 Chrome、Edge、Telegram、YouTube、ChatGPT 等），保存到应用库。

#### 4.4 创建并配置 iOS Per-App VPN Profile（逐项对照填写）
使用 ManageEngine 时，**请务必使用原生的 Per-App VPN 表单**（只有原生表单才能在 ManageEngine 控制台直接勾选关联 App Repository 中的应用；构建产物里的 `AppRoute-PerAppVPN.mobileconfig` 主要用于 Jamf / SimpleMDM / MicroMDM 等其他 MDM 平台）。

1. 进入 **Device Management → Profiles → Create Profile → Apple (iOS / iPadOS)**。
2. 填写 Profile 名称（如 `AppRoute Per-App VPN`），点击 **Continue**。
3. 在左侧策略列表中选择 **Per-App VPN**，对照第 3 步自检页查看到的真实 ID 逐项填写：

| ManageEngine 配置项 | 填写内容 / 选项 | 说明 |
| --- | --- | --- |
| **Connection Name**（连接名称） | `AppRoute 应用分流`（可自定义） | 在 iPhone 系统 VPN 列表中显示的名称 |
| **Connection Type**（连接类型） | **`Custom SSL`** | 自定义 NetworkExtension 必选此项 |
| **Identifier**（主 App Bundle ID / `VPNSubType`） | 第 3 步自检页的 **主 Bundle ID**（默认 `com.approute.ios`） | 必须与实际安装的主 App Bundle ID 完全一致 |
| **Provider Bundle Identifier**（扩展 Bundle ID） | 第 3 步自检页的 **扩展 Bundle ID**（默认 `com.approute.ios.proxy`） | 必须与 `AppRouteProxy.appex` 的 Bundle ID 完全一致（**关键项，切勿留空**） |
| **Provider Type**（提供者类型） | **`Packet Tunnel`**（`packet-tunnel`） | ⚠️ 必须选 **Packet Tunnel**（享有 50 MB 扩展内存上限，不要选 App Proxy） |
| **Server Name / IP Address**（服务器地址） | `127.0.0.1` | 占位地址，实际转发由内嵌 `sing-box` 接管 |
| **Authentication Type / Account / Password** | 选 `Password`（若必填，任意填占位值如 `approute`） | 本扩展不依赖此字段鉴权 |
| **Connect Automatically / On-Demand Match App** | **开启（Enabled）**（与 `.mobileconfig` 默认值一致） | 打开被关联的 App 时由 iOS 自动按需唤醒扩展；在 App 内开关 **「AppRoute 总开关」** 时会自动同步尝试启停系统按需连接。若 MDM 锁定了按需连接导致关闭总开关时无法修改，扩展会自动停核并切为纯直连透传，如需彻底放行流量（例如改用其他 VPN）可去系统「设置 → VPN → AppRoute」关闭一次按需连接 |
| **Safari Domains**（可选，推荐用于首测） | `ip.sb`、`ifconfig.me`、`httpbin.org`、`api.ipify.org` | 仅对列出的域名在 Safari 中触发分流，便于首测验证 |
| **Proxy**（系统代理） | **`None`**（关闭/留空） | 代理转发全部在 AppRoute 内部完成 |
| **Custom Data**（自定义键值对） | 留空 | 节点和规则通过 App Group 共享 |

4. 在本策略的 **Associated Apps / Add App** 区域，点击 **Add App**，勾选第 4.3 步添加的目标 App，点击 **Save** → **Publish**。
   - 更多控制台细节可参考官方文档：[ManageEngine MDM Help Center](https://www.manageengine.com/mobile-device-management/help/)。

#### 4.5 下发 Profile 与受管 App 到 iPhone
1. 进入 **Device Management → Devices**，选中你的 iPhone。
2. 点击 **Actions → Associate Profile**，勾选 `AppRoute Per-App VPN` 并下发。
3. 点击 **Actions → Distribute Apps**，将第 4.3 步添加的目标 App 分发到该 iPhone：
   - 如果手机上此前已安装过该 App，iPhone 会弹窗询问“是否允许 ManageEngine 管理此 App”，点击 **「管理」** 即可无缝转为受管应用（不会丢失应用数据）。
4. 等待数秒后切回 AppRoute，继续执行第 5 步即可启动并验证。

---

### 第 5 步：导入节点、配置分流并开启总开关

#### 5.1 导入节点与测速
切换到 AppRoute 底部 **「节点」** Tab（或在 **「概览」** 页点右上角 **`+`** / 中间「快捷操作」）：
1. **导入订阅 / 分享链接**：点击 **「导入订阅」**，支持：
   - **订阅链接**：粘贴 `http(s)` Clash YAML / Base64 订阅或单条分享链接，点击「拉取并分析」查看解析体检报告（过滤伪节点与去重统计）后确认导入；
   - **批量文本**：粘贴多行分享链接或 Clash YAML 内容；
   - **扫描本机端口**：点击 **「扫描本机端口」** 可自动探测 `127.0.0.1` 上其他 VPN 开放的 SOCKS5 / HTTP 端口并验证 Google 连通性，一键添加并设为默认回退节点；
   - **手动添加节点**：添加局域网或自定义 SOCKS5 / HTTP 代理。
2. **节点测速**：在 **「节点」** Tab 顶部点击 **「全部测速」**，查看各节点 TCP 握手延迟。
3. **订阅健康管理**：「节点」Tab 中的 **「订阅健康」** 卡片会展示每个 `http(s)` 来源的已用/剩余流量、到期倒计时、过滤/去重统计与更新时间；开启「自动更新订阅」后，App 回到前台会自动刷新超过 24 小时未更新的来源，若节点数异常暴跌会自动保护跳过（手动刷新时需二次确认）。

#### 5.2 配置按应用分流与规则集
切换到 AppRoute 底部 **「分流」** Tab。应用绑定关系完全由 MDM 下发，**不支持在 App 内手动添加或绑定 App**：
1. **直接读取描述文件已绑定的 App（无需配置任何 MDM 服务器账号 / API）**：
   - 列表来源为 `NETunnelProviderManager.loadAllFromPreferences` 加载到的系统 Per-App Packet Tunnel VPN 配置，并通过运行时字段（`copyAppRules` / `appRules` KVC / ivar 扫描，兼容 `NSSet`）提取其中已绑定的 App Bundle ID；iOS 沙盒不允许 App 直接打开 `.mobileconfig` 原文件，这是系统提供的配置读取通道。
   - 部分 iOS 版本会对 `appRules` 的 getter 与 ivar 返回 `nil`，但 `-[NETunnelProviderManager description]` 描述文本仍完整包含 `appRules = ( matchSigningIdentifier = ... )`——桥接层会自动从 `description` 文本正则解析出全部 Bundle ID 作为兜底。列表**严格只显示描述文件里绑定的 App**（自动剔除扩展子进程），不再根据隧道转发日志混入观测到的 App。
   - MDM 后台刚调整关联时，点击分流页右上角 **「重新读取」** 即可重新加载系统 VPN 配置。
2. **理解「描述文件已绑定」与历史保留规则**：
   - **描述文件已绑定**（绿）：出现在系统 VPN 配置的 `appRules` 中。若某 App 实际未关联 Per-App VPN（VPNUUID），流量不会进隧道，配节点也不会生效。若系统未返回可读绑定列表，页面显示空态提示，可点「重新读取」或在「诊断详情」查看运行时字段扫描。
   - 本地原有规则如果不在上方绑定列表里，会归入底部 **「历史本地规则（不支持手动绑定）」**：规则数据**永不自动删除**，仅只读展示；你可手动点「删除保留记录」清理单条（二次确认），不会触碰 MDM 配置。若日后描述文件中绑定了该应用，旧规则自动恢复匹配。
3. **为每个 MDM 应用选择模式与节点**：
   - 打开该应用的独立开关；
   - 选择分流模式：
     - **直连**：始终走 `DIRECT`；
     - **规则分流**：按小火箭 `.conf` 规则集分流（国内域名 / `GEOIP,CN` 直连，海外流量走绑定节点）；
     - **全部代理**：该 App 全部流量走绑定节点；
   - 选择目标代理节点（切换模式或节点会自动断开该 App 存量连接，秒级生效）。
3. **管理小火箭分流规则集（可选）**：在 **「分流」** Tab 点击 **「小火箭分流规则集 → 管理」**，默认已离线内置 `sr_top500_whitelist`（Top 500 国内直连 + `GEOIP,CN`），可切换在线推荐规则（如 `lazy.conf`、`sr_cnip.conf`、去广告版），或通过链接 / 「文件」App / 文本导入自定义 `.conf`。
4. **全局默认回退策略（可选）**：在 **「分流」** Tab 或 **「概览」** Tab 的 **「全局默认回退 / 默认回退策略」** 中，可设置“开关关闭或未单独配置规则的受管 App”默认走 `直连`、`规则分流` 还是 `全部代理`（例如配合本机其他 VPN 端口作为默认回退）。

#### 5.3 开启「AppRoute 总开关」并验证内核
1. 切回底部 **「概览」** Tab，确认主卡片不再显示 `待配置 MDM`（点击右上角刷新按钮可重新检测）。
2. **打开主卡片上的「AppRoute 总开关」**（⚠️ 全新安装默认关闭，只有打开后 `sing-box` 才会启动并显示操作按钮）。
3. 点击主卡片下方的 **「唤醒扩展」**（若已运行显示「重新连接」），再点击 **「检测内核」**，确认弹出提示返回：
   `扩展已响应: pong (总开关开启, sing-box运行中, N节点)`。
4. 可随时点右上角滑块进入 **「诊断与高级设置」**，确认 `MDM Provider ID` 与 `扩展 Bundle ID` 一致且 `最近断开 / 报错` 为 `无`。

---

### 第 6 步：验证分流效果

1. **一键实测真实出口（出口分身）**：在 **「概览」** Tab 的 **「出口分身」** 卡片中，查看每个启用 App 的策略与累计上下行流量；点击 **「验证出口」**（或右上角菜单「验证全部出口」），扩展会经对应出站直连 `ipwho.is` 返回真实出口 IP、国家/城市和延迟。
2. **真机 App 流量实测**：
   - 打开已在第 4.5 步设为受管应用并在第 5.2 步配置代理的目标 App（或用 Safari 访问已填入 `Safari Domains` 的 `https://ip.sb`）；
   - 切回 AppRoute，进入底部 **「日志」** Tab（可按 全部 / 代理 / 直连 筛选，或点「同步扩展最新日志」），确认能看到对应 Bundle ID 命中指定节点的实时转发记录；
   - 在 **「节点」** Tab 卡片上也可查看各节点的累计转发流量与最近实测地区。

---

## 工程结构

```text
AppRoute-iOS/
├── approute.config.json                    # 唯一标识符配置文件（Bundle ID / App Group / VPNUUID）
├── scripts/
│   └── sync-config.py                      # 编译前自动同步脚本
├── .github/workflows/build-ipa.yml         # GitHub Actions 自动同步、测试并构建未签名 IPA 与 .mobileconfig
├── AppRoute/                               # 主 App (SwiftUI) 与图标资源
│   ├── AppRouteApp.swift                   # App 入口
│   ├── ContentView.swift                   # 4 Tab 主界面（概览/分流/节点/日志）与诊断弹窗
│   ├── AppRouteSheets.swift                # 订阅导入、本机 VPN 全端口扫描、手动加节点弹窗
│   ├── AppRouteBridge 调用                  # 通过 Shared/AppRouteBridge.h/.m 运行时安全读取描述文件 appRules
│   ├── RuleConfigSheet.swift               # 小火箭 .conf 分流规则集管理界面
│   ├── TrafficAndSubscriptionViews.swift   # 出口分身、流量统计与订阅健康组件
│   ├── GlassTheme.swift                    # 界面主题与玻璃组件样式
│   ├── AppRoute.entitlements               # 主 App Entitlements（由脚本自动同步）
│   ├── Info.plist
│   └── Assets.xcassets/
├── AppRouteProxy/                          # NEPacketTunnelProvider 网络扩展 (.appex, 50MB 内存预算)
│   ├── PacketTunnelProvider.swift          # Per-App Packet Tunnel L3 读写循环、热更新与核心生命周期管理
│   ├── TrafficTracker.swift                # 按 App / 节点维度的流量统计汇总
│   ├── AppRouteProxy.entitlements          # 扩展 Entitlements（由脚本自动同步）
│   └── Info.plist
├── Shared/                                 # 主 App 与扩展共享配置、流量与日志存储
│   └── AppRouteConfig.swift
├── Core/                                   # Go (gVisor + sing-box) 核心、解析器、规则引擎与探测模块
│   ├── core.go                             # sing-box 启停、50MB 内存限制与 TCP 测速
│   ├── tun_engine.go                       # gVisor L3/L4 协议栈、按 App 多节点直拨、SNI/Host 嗅探与 UDP 熔断
│   ├── dns.go                              # 进程内分流 DNS（国内 AliDNS/DNSPod + 代理 DoH + IP 反查缓存）
│   ├── parser.go                           # 多协议订阅与分享链接解析器
│   ├── subscription_report.go              # 伪节点过滤与端点去重分析
│   ├── rules.go                            # Shadowrocket .conf 编译与 sing-box rule_set 注入
│   ├── scanner.go                          # 本机 1~65535 代理端口扫描与 Google 204 验证
│   ├── probe.go                            # 真实出站 HTTPS 出口 IP / 地区探测
│   ├── assets/                             # 内置默认规则与 CN IPv4 段
│   │   ├── default_shadowrocket.conf
│   │   └── cn_ipv4.txt
│   └── go.mod
├── mdm/                                    # Per-App VPN MDM 描述文件模板（由脚本自动同步）
│   └── AppRoute-PerAppVPN.mobileconfig
└── project.yml                             # XcodeGen 工程定义（由脚本自动同步）
```

---

## 常见问题排查

- **诊断显示 `.appex` 缺失 ❌**：签名工具在重签 IPA 时移除了插件目录，请关闭“移除插件 / Remove PlugIns”选项后重新签名。
- **App Group 共享失败 ❌**：确认主 App 与扩展的描述文件使用显式 App ID 且绑定了同一个 App Group ID；若直接重签公版 IPA 失败，请通过 GitHub Actions `Run workflow` 填入你的 `main_bundle_id` / `proxy_bundle_id` / `app_group_id` 现编一份匹配的 IPA（或本地先运行 `python3 scripts/sync-config.py` 再编译）。
- **概览页显示「待配置 MDM」**：说明设备尚未通过 MDM 下发 Per-App VPN Profile，或 Profile 中的 `Identifier`（`VPNSubType`）/ `Provider Bundle Identifier` 与第 3 步自检页显示的真实 Bundle ID 不一致。
- **看不到「唤醒扩展 / 检测内核」按钮，或所有流量都走直连**：请先打开概览页主卡片上的 **「AppRoute 总开关」**（全新安装默认关闭），并确认对应 App 规则已开启且选定了代理节点。
- **关闭总开关后绑定 App 走直连但仍挂着 VPN 图标**：这是设计的“待机直连”模式——`sing-box` 核心已停止、扩展只做直连透传，系统按需连接保持原样以保证随时切回代理不断网。如需让 AppRoute 完全断开 VPN（例如改用其他全局 VPN），前往 iPhone **设置 → VPN** 手动关闭 AppRoute 连接与“按需连接”即可。
- **目标 App 流量未被拦截**：确认该 App 已在 ManageEngine 中通过 **Distribute Apps** 转为受管应用（安装/接管时点了「管理」），且在 Per-App VPN 策略中已勾选关联该 App。
- **Safari 只有部分网站走代理或完全不走代理**：Safari 为系统内置应用，无法在 App Repository 中关联，仅对 ManageEngine Per-App VPN 策略里 **`Safari Domains`** 中列出的域名生效。
- **部分 App 偶发绕过代理**：点击概览页右上角滑块进入 **「诊断与高级设置」**，确保 **「拦截 UDP 443」** 保持开启（默认开启），强制 HTTP/3 / QUIC 回退到 TCP 走代理。
