# AppRoute-iOS

简体中文 | [English](README.en.md)

基于 iOS 官方 `NEAppProxyProvider`（Per-App VPN）与内嵌 `sing-box` Go 内核的**按应用（Bundle ID）多节点分流**工具。

不同 App（如 Safari、Chrome、Edge、Telegram、YouTube、ChatGPT 等）可以各自绑定不同的代理节点，未开启独立开关或未配置规则的应用流量默认**直连（`DIRECT`）**。

---

## 核心特性

- **按应用（Bundle ID）独立分流**：为每个 App 单独指定出站节点；开关关闭或未命中规则时默认走 `DIRECT` 直连。
- **内嵌 `sing-box` 核心**：通过 `gomobile` 将 `sing-box`（v1.11）静态编译为 `AppRouteCore.xcframework`，并针对 iOS NetworkExtension 50MB 内存限制启用严格 GC 与内存上限（30MB）。
- **多协议与订阅解析**：支持 Clash YAML 订阅、Base64 订阅以及单条/批量分享链接（`VLESS`、`Trojan`、`VMess`、`Shadowsocks`、`Hysteria2`、`SOCKS5`、`HTTP`），支持手动添加 SOCKS5 / HTTP 节点与一键 TCP 握手测速。
- **热更新与存量连接断开**：切换某个 App 的出站节点后，主 App 通过 `sendProviderMessage` 通知扩展重载配置并主动断开该 App 旧连接，新策略秒级生效。
- **QUIC 回退控制**：支持拦截 UDP 443（使 QUIC 回退到 TCP 走代理），防止部分 App 绕过 TCP 代理。
- **标识符单点配置**：只需在 `approute.config.json` 修改一次（或在 GitHub Actions 手动构建时填入参数），编译前脚本会自动同步到工程配置、Entitlements 与 MDM 描述文件，Swift 代码通过 `Info.plist` 自动引用。
- **内置诊断与拦截日志**：自动检测 `.appex` 扩展保留状态、App Group 共享读写、`NEAppProxyProviderManager` 与 MDM 配置状态，并记录扩展实时转发日志。
- **出口分身与流量统计**：为启用的 App 展示绑定节点/规则模式、累计上下行流量；可在扩展内通过真实 sing-box 出站发起 HTTPS 出口探测，返回出口 IP、国家/地区和请求延迟，并支持节点维度流量汇总。
- **多订阅来源与健康管理**：支持多个 `http(s)` 订阅独立更新与分组展示，解析 `subscription-userinfo` 响应头展示套餐用量和到期天数；自动过滤流量/到期/官网提示类伪节点、去重相同端点，并提供前台定期自动更新、节点数异常暴跌保护确认。

---

## 使用前需要准备什么

在开始构建和部署前，请确认你已准备好以下全部条件：

| 必需项 | 说明 |
| --- | --- |
| **iOS 设备** | **iOS 17.0 及以上真机**（Xcode 模拟器无法完整运行 `NEAppProxyProvider`）。 |
| **开发者证书与描述文件** | 必须支持以下两项 Entitlements：<br>1. `com.apple.developer.networking.networkextension`（包含 `app-proxy-provider`）<br>2. `com.apple.security.application-groups`<br>⚠️ 免费个人 Apple ID 证书**不包含** `app-proxy-provider` 权限，需要付费 Apple Developer 账号或具备对应 NetworkExtension 权限的签名证书，且需同时为主 App 与 `AppRouteProxy.appex` 签发匹配的描述文件。 |
| **MDM 管理平台** | Apple 限制 `NEAppProxyProvider`（Per-App VPN）必须通过 MDM 下发 `com.apple.vpn.managed.applayer` 配置描述文件并将目标 App 作为受管应用绑定到同一个 `VPNUUID`。<br>推荐使用 **[ManageEngine Mobile Device Manager Plus Cloud](https://www.manageengine.com/mobile-device-management/free-mdm-software.html)**（云端版，25 台设备以内永久免费，无需自建服务器）。 |
| **代理节点 / 订阅** | 至少一个可用的订阅链接（Clash YAML / Base64）或节点分享链接（VLESS / Trojan / VMess / SS / Hysteria2 / SOCKS5 / HTTP）。 |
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
| **`mainBundleId`** | 主 App 的 Bundle ID | 填写你在 [Apple Developer Portal](https://developer.apple.com/account/resources/identifiers/list)（或签名描述文件）中为**主 App** 配置的 Bundle ID（如 `com.yourname.approute`），该 App ID 需开启 **Network Extensions** 与 **App Groups** 权限。 |
| **`proxyBundleId`** | 代理扩展（`AppRouteProxy.appex`）的 Bundle ID | 填写为**网络扩展**创建的独立 Bundle ID，必须以 `mainBundleId.` 为前缀（通常为 `<mainBundleId>.proxy`，如 `com.yourname.approute.proxy`），同样需开启 **Network Extensions** 与 **App Groups** 权限。 |
| **`appGroupId`** | 主 App 与代理扩展共享配置和日志的容器 ID | **必须以 `group.` 开头**（如 `group.com.yourname.approute`）：<br>1. **自签/个人开发者账号**：登录 [Apple Developer → Identifiers → App Groups](https://developer.apple.com/account/resources/identifiers/list/applicationGroup) 新建一个 Group ID，再分别进入主 App 和扩展的 App ID 勾选 **App Groups** 并绑定这同一个 Group ID，最后重新生成两个描述文件。<br>2. **使用现成签名证书/描述文件**：直接查看你的 `.mobileprovision` 中的 `com.apple.security.application-groups` 字段，原样抄进来即可（主 App 与扩展必须一致）。 |
| **`vpnUUID`** | MDM 中将 Per-App VPN 配置与受管 App 绑定的唯一标识（**不会写死在 App 或扩展包内**，仅用于 MDM 描述文件） | 标准 UUID 格式：<br>1. 如果你在第 4 步使用 **ManageEngine 原生 Per-App VPN 表单**，ManageEngine 会在后台自动生成并管理关联关系，**此项保持默认值即可，无需修改**。<br>2. 如果你选择直接上传构建产物中的 `AppRoute-PerAppVPN.mobileconfig`，可保持默认值，或用命令行 `uuidgen` 生成一个新的大写 UUID 填入即可。 |

你只需要修改这**一个文件**（如果你计划直接下载公版未签名 IPA 后再用签名工具改 Bundle ID 重签，**甚至可以跳过此步**，因为 App 和扩展会在运行时自动从签名后的 `embedded.mobileprovision` 读取真实 App Group，并自动识别重签后的主/扩展 Bundle ID）：
- **编译前自动同步**：运行 `python3 scripts/sync-config.py`（GitHub Actions 会在构建前自动执行）会自动同步更新 `project.yml`、`AppRoute.entitlements`、`AppRouteProxy.entitlements` 以及 `mdm/AppRoute-PerAppVPN.mobileconfig`。
- **运行时自动适配**：Swift 代码（`Shared/AppRouteConfig.swift`）会优先从签名包内的 `embedded.mobileprovision` 与真实包信息自动读取 `App Group` 和主/扩展 Bundle ID，取不到时再回退读取 `Info.plist`，因此**支持出公版包后直接用签名工具改 Bundle ID 重签，无需重新编译**。
- **不想改仓库文件？** 使用 GitHub Actions 的 **Run workflow** 手动构建时，可以直接在网页表单中填入 `main_bundle_id`、`app_group_id` 等参数进行临时覆盖，不污染仓库默认配置。

---

### 第 2 步：构建未签名 IPA 与匹配的 MDM 描述文件

#### 方式 A：GitHub Actions 云端构建 / Release 下载（推荐）

1. 直接在仓库的 **Releases** 页面下载最新发布的 `AppRoute-unsigned.ipa`（推送 `v*` 标签如 `v0.1` 时会自动构建并发布 Release）。
2. 如需自行触发构建：Fork 或推送本仓库到你的 GitHub 账号下，打开 **Actions** → **Build iOS IPA** → 点击 **Run workflow**（可直接在表单中填写你的 `main_bundle_id` 与 `app_group_id` 临时覆盖）。
3. 构建完成后，在产物（Artifacts）或对应 Release 附件中可同时获得：
   - `AppRoute-unsigned.ipa`（未签名安装包）
   - `AppRoute-PerAppVPN.mobileconfig`（已自动同步好你的 Bundle ID 与 `VPNUUID` 的 MDM 描述文件）

#### 方式 B：本地 macOS 构建

```bash
# 1. 根据 approute.config.json 同步工程配置、Entitlements 和 MDM 描述文件
python3 scripts/sync-config.py

# 2. 安装 gomobile 并编译 sing-box Go 核心为 xcframework
go install golang.org/x/mobile/cmd/gomobile@latest
go install golang.org/x/mobile/cmd/gobind@latest
cd Core
go mod tidy
gomobile init
gomobile bind -target=ios/arm64 -iosversion=17.0 -tags="with_quic,with_utls" -ldflags="-s -w" -o AppRouteCore.xcframework .
cd ..

# 3. 生成 Xcode 工程并打开
brew install xcodegen
xcodegen generate
open AppRoute.xcodeproj
```

在 Xcode 中为主 App（`AppRoute`）与扩展（`AppRouteProxy`）分别选择对应的 Signing Team 与 Provisioning Profile 后直接编译安装到真机即可。

---

### 第 3 步：签名并安装到 iPhone（云端 IPA 路径）

1. 使用你的签名工具（支持同时签主 App 与 App Extension）对 `AppRoute-unsigned.ipa` 进行签名：
   - **主 App** 使用你的主 Bundle ID 对应的描述文件；
   - **`PlugIns/AppRouteProxy.appex`** 使用扩展 Bundle ID 对应的描述文件；
   - ⚠️ **切勿勾选“移除插件 / Remove PlugIns”**，否则扩展会被删掉导致无法代理。
2. 将签名后的 IPA 安装到 iPhone。

> **💡 直接重签公版 IPA（免改代码、免重新编译）**：
> - 你可以直接下载公版 `AppRoute-unsigned.ipa`，在签名工具中直接修改为主 App 的目标 Bundle ID 并签名安装（保留插件，确保证书含 `app-proxy-provider` 与 `App Groups` 权限）。
> - **无需为了换证书/改 Bundle ID 重新出包**：签名工具会自动同步修改 `.appex` 扩展的 Bundle ID；App 与扩展启动时会自动从签名包内的 `embedded.mobileprovision` 识别真实的 App Group；`VPNUUID` 也不写死在安装包内。
> - 安装完成后，打开 App → **「签名诊断与高级设置」**，直接查看重签后的真实 **主 Bundle ID**、**扩展 Bundle ID** 与 **当前 App Group**，并将主/扩展 Bundle ID 填入第 4 步的 ManageEngine 表单即可使用。

---

### 第 4 步：使用 ManageEngine MDM 下发 Per-App VPN（完整教程）

推荐使用 **[ManageEngine Mobile Device Manager Plus Cloud](https://www.manageengine.com/mobile-device-management/free-mdm-software.html)**（25 台设备以内永久免费，首次注册会提供 30 天企业版试用，到期后自动转为免费版，不会失效）。

#### 4.1 注册账号与配置 APNs 证书
1. 前往 [ManageEngine Mobile Device Manager Plus 免费版页面](https://www.manageengine.com/mobile-device-management/free-mdm-software.html) 注册并登录 Cloud 控制台。
2. 进入 **Enrollment → Apple → APNs Certificate**，按照页面指引下载 CSR 文件。
3. 使用任意 Apple ID 登录 [Apple Push Certificates Portal](https://identity.apple.com/pushcert/)，上传 CSR 文件并下载生成的 `.pem` 推送证书。
4. 回到 ManageEngine 上传该 `.pem` 证书，完成 iOS 设备管理初始化。

#### 4.2 将 iPhone 录入（Enroll）到 ManageEngine
1. 在控制台进入 **Enrollment → Devices → Enroll Device → iOS / iPadOS**，输入你的邮箱发送邀请链接（或直接展示二维码）。
2. 在 iPhone 的 Safari 浏览器中打开邀请链接，下载 MDM 描述文件。
3. 打开 iPhone **设置 → 通用 → VPN 与设备管理**，安装刚下载的 ManageEngine MDM 描述文件，并按提示信任。
4. 回到 ManageEngine 控制台的 **Device Management → Devices**，确认你的 iPhone 已显示为 **Managed** 状态。

#### 4.3 在 ManageEngine 中添加需要分流的目标 App（App Repository）
> **注意**：iOS 仅对“受管应用（Managed App）”且绑定了 Per-App VPN 的 App 触发 `NEAppProxyProvider` 拦截。

1. 进入 **Device Management → App Repository → Add App → Apple Store App**。
2. 搜索并逐个添加你想单独分流的 App（如 Chrome、Edge、Telegram、YouTube、ChatGPT 等），保存到应用库。

#### 4.4 创建并配置 iOS Per-App VPN Profile（逐项对照填写）
推荐使用 ManageEngine 原生的 **Per-App VPN** 策略表单，可直接勾选应用库中的目标 App（也可以通过 Custom Configuration 上传构建产物里的 `AppRoute-PerAppVPN.mobileconfig`，见下方说明）：

1. 进入 **Device Management → Profiles → Create Profile → Apple (iOS / iPadOS)**。
2. 填写 Profile 名称（如 `AppRoute Per-App VPN`），点击 **Continue**。
3. 在左侧策略列表中选择 **Per-App VPN**，**按以下表格逐项完整填写**（切勿遗漏 `Identifier`、`Provider Bundle Identifier` 和 `Provider Type`）：

| ManageEngine 配置项 | 填写内容 / 选项 | 说明 |
| --- | --- | --- |
| **Connection Name**（连接名称） | `AppRoute 应用分流`（可自定义） | 在 iPhone 系统 VPN 列表中显示的名称 |
| **Connection Type**（连接类型） | **`Custom SSL`** | 自定义 NetworkExtension 必选此项 |
| **Identifier**（主 App Bundle ID / `VPNSubType`） | 你的 `mainBundleId`（默认 `com.approute.ios`） | 必须与签名安装的主 App Bundle ID 完全一致 |
| **Provider Bundle Identifier**（Plugin / 代理扩展 Bundle ID） | 你的 `proxyBundleId`（默认 `com.approute.ios.proxy`） | 必须与 `PlugIns/AppRouteProxy.appex` 的 Bundle ID 完全一致（**关键项，勿漏填**） |
| **Provider Type**（提供者类型） | **`App Proxy`**（`app-proxy`） | ⚠️ 必须选择 **App Proxy**（不要选 Packet Tunnel），本工程基于 `NEAppProxyProvider` |
| **Server Name / IP Address**（服务器地址） | `127.0.0.1` | 占位地址，实际连接转发由 AppRoute 内嵌 `sing-box` 接管 |
| **Authentication Type / Account / Password** | 选 `Password`（若账号密码为必填，任意填占位值如 `approute`） | 本扩展不依赖此字段鉴权 |
| **Connect Automatically / On-Demand Match App** | **开启（Enabled）** | 打开被关联的 App 时由 iOS 自动按需唤醒 `AppRouteProxy` 扩展 |
| **Safari Domains**（可选，推荐用于首测） | `ip.sb`、`ifconfig.me`、`httpbin.org`、`api.ipify.org` | 填入后可直接用 Safari 访问 `https://ip.sb` 验证扩展是否被成功触发 |
| **Proxy**（系统代理） | **`None`**（关闭/留空） | 分流与代理转发全部在 AppRoute 内部完成，无需在 MDM 层配置代理 |
| **Custom Data**（自定义键值对） | 留空 | 节点和规则通过 App Group 共享，无需额外配置 |

4. 在本策略的 **Associated Apps / Add App** 区域，点击 **Add App**，从 App Repository 中勾选第 4.3 步添加的目标 App，点击 **Save** → **Publish**。
   - **备选（上传 `.mobileconfig`）**：如果不想手动填表，也可以在 **Profiles → Create Profile → Apple → Custom Configuration** 中直接上传构建产物里的 `AppRoute-PerAppVPN.mobileconfig`（已自动填好上述全部字段）；但如需在 ManageEngine 后台直接下拉绑定 App Repository 中的 App，建议优先使用上面的原生 **Per-App VPN** 表单。
   - 更多 ManageEngine 控制台细节可参考官方文档：[ManageEngine MDM Help Center](https://www.manageengine.com/mobile-device-management/help/)。

#### 4.5 下发 Profile 与受管 App 到 iPhone
1. 进入 **Device Management → Devices**，选中你的 iPhone。
2. 点击 **Actions → Associate Profile**，勾选刚发布的 `AppRoute Per-App VPN` 并下发。
3. 点击 **Actions → Distribute Apps**，将第 4.3 步添加的目标 App 分发到该 iPhone：
   - 如果手机上此前已安装过该 App，iPhone 会弹窗询问“是否允许 ManageEngine 管理此 App”，点击 **「管理」** 即可无缝转为受管应用（不会丢失应用数据）。
4. 下发完成后，可先用 iPhone 自带 Safari 打开 `https://ip.sb`（若配置了 `SafariDomains`）或直接打开目标受管 App，验证 Per-App VPN 已被系统按需唤醒。

---

### 第 5 步：打开 App 自检环境

打开 iPhone 上的 **AppRoute**，展开顶部的 **「签名诊断与高级设置」**，逐项确认：

- **内嵌扩展 (`.appex`)**：显示 `已保留 ✅`
- **App Group 共享**：显示 `正常 ✅`
- **主 Bundle ID / 扩展 Bundle ID / MDM Provider ID**：与你的签名配置及 `.mobileconfig` 完全一致
- **应用分流引擎状态**：成功识别到 MDM Per-App 配置后，可点击 **「唤醒扩展」** 与 **「检测内核」**，确认扩展返回 `pong (sing-box运行中, ...)`

---

### 第 6 步：导入节点与配置按应用分流

1. **导入节点**：点击左上角 **`+`**（或展开「代理节点列表」→「导入订阅」），支持：
   - 粘贴 Clash YAML 订阅 URL 或单条分享链接自动拉取解析；
   - 批量粘贴多行节点链接或 Clash YAML 内容；
   - 手动添加 SOCKS5 / HTTP 节点。
2. **节点测速**：在「代理节点列表」中点击 **「全部测速」**，查看各节点 TCP 握手延迟。
3. **配置应用规则**：
   - 在 **「按应用指定节点」** 区域点击 **「添加应用分流规则」**，可从常见应用预设选择或手动填写目标 App 的 Bundle ID；
   - 打开该应用的独立开关并选择目标节点，即可让该应用走指定节点；
   - 关闭开关或未添加规则的应用流量**默认走 `DIRECT` 直连**；
   - 切换节点后会自动断开该应用存量连接，新策略秒级生效。
4. **验证分流效果**：打开目标 App 访问网络后切回 AppRoute，在 **「出口分身」** 卡片中可查看各 App 的出站策略和累计上下行流量；点击 **「验证出口」** 会经对应出站实测出口 IP、国家/地区和请求延迟（需扩展已唤醒，查询服务为 `ipwho.is`）。
5. **管理多订阅与套餐用量**：「节点」页的 **「订阅健康」** 卡片会展示各来源的已用/剩余流量、到期倒计时与最近更新时间。更新时按来源替换旧节点，自动过滤流量/到期提示类伪节点并去重；App 回到前台会对超过 24 小时未更新的来源做自动刷新。若节点数较上次异常锐减，自动更新会保护性跳过，手动更新也会要求二次确认。

---

## 工程结构

```text
AppRoute-iOS/
├── approute.config.json                # 唯一标识符配置文件（Bundle ID / App Group / VPNUUID）
├── scripts/
│   └── sync-config.py                  # 编译前自动同步脚本
├── .github/workflows/build-ipa.yml     # GitHub Actions 自动同步并构建未签名 IPA 与 .mobileconfig
├── AppRoute/                           # 主 App (SwiftUI) 与应用图标资源
│   ├── AppRouteApp.swift
│   ├── ContentView.swift
│   ├── AppRouteSheets.swift
│   ├── AppRoute.entitlements
│   ├── Info.plist
│   └── Assets.xcassets/
├── AppRouteProxy/                      # NEAppProxyProvider 网络扩展 (.appex)
│   ├── AppProxyProvider.swift
│   ├── AppRouteProxy.entitlements
│   └── Info.plist
├── Shared/                             # 主 App 与扩展共享配置与日志存储
│   └── AppRouteConfig.swift
├── Core/                               # Go (sing-box) 核心封装与多协议订阅解析器
│   ├── core.go
│   ├── parser.go
│   └── go.mod
├── mdm/                                # Per-App VPN MDM 描述文件模板（由脚本自动同步）
│   └── AppRoute-PerAppVPN.mobileconfig
└── project.yml                         # XcodeGen 工程定义（由脚本自动同步）
```

---

## 常见问题排查

- **诊断显示 `.appex` 缺失**：重签 IPA 时签名工具移除了插件目录，请关闭“移除插件/PlugIns”选项后重新签名。
- **App Group 共享失败**：请确认 `approute.config.json` 中的 `appGroupId` 与签名描述文件完全一致，并在生成工程前运行了 `python3 scripts/sync-config.py`。
- **提示「权限正常（待安装 MDM 描述文件）」**：说明设备尚未通过 ManageEngine 下发 `AppRoute-PerAppVPN.mobileconfig`，或描述文件中的 `VPNSubType` / `ProviderBundleIdentifier` 与实际安装的 App 不匹配。
- **扩展未拦截目标 App 流量**：请确认目标 App 已在 ManageEngine 中作为受管应用关联到同一个 `VPNUUID`；未关联 MDM 的普通 App 不会由 iOS 交由 `NEAppProxyProvider` 接管。
- **部分 App 仍走直连或偶发绕过**：请在「签名诊断与高级设置」中保持开启 **「拦截 UDP 443 (QUIC 回退 TCP)」**，强制 HTTP/3 / QUIC 流量回退到 TCP 走代理。
