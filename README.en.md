# AppRoute-iOS

[简体中文](README.md) | English

A **per-app (Bundle ID) multi-node proxy router** for iOS powered by Apple's official `NEPacketTunnelProvider` (Per-App Packet Tunnel VPN, 50 MB Jetsam ceiling) and an embedded `gVisor` + `sing-box` Go core.

Assign different outbound proxy nodes to individual iOS apps (such as Safari, Chrome, Edge, Telegram, YouTube, ChatGPT, etc.) and choose **Direct**, **Rule-Based Split**, or **Global Proxy** independently per app. Disabled rules and unconfigured apps follow your **Default Fallback Policy** (`DIRECT` by default, or any proxy node / local VPN port).

---

## Key Features

- **Per-App (Bundle ID) Routing with 3 Modes**: Bind each app to its own outbound node and choose **`DIRECT`**, **`RULE` (Shadowrocket rules)**, or **`GLOBAL` (proxy all)** per app, plus a configurable **Default Fallback Policy**.
- **Built-in Shadowrocket `.conf` Rule Engine**: Ships with an offline `sr_top500_whitelist` + `GEOIP,CN` ruleset, one-tap online rule presets, custom `.conf` URL/file/text import, and automatic remote `RULE-SET` expansion.
- **Master Switch & Standby Direct Passthrough**: Fresh installs start with the **AppRoute Master Switch** OFF so `sing-box` only runs when enabled. Turning it OFF stops the core and closes active flows (or drops to pure direct passthrough if MDM locks On-Demand), making coexistence with other VPN apps effortless.
- **Embedded `gVisor` + `sing-box` Core with In-Process TCP/UDP/DNS Forwarding**: Compiles `gVisor` + `sing-box` (v1.11) into `AppRouteCore.xcframework` via `gomobile` with a strict 30MB soft memory limit and responsive GC to stay safely under iOS `NEPacketTunnelProvider`'s 50MB Jetsam ceiling. Identifies per-app traffic via `NEPacket.metadata.sourceAppSigningIdentifier`, dials bound outbounds directly in-process with split-DNS and TLS SNI / HTTP Host sniffing, and rejects proxied UDP 443 via ICMP Port Unreachable for instant QUIC → TCP fallback.
- **Multi-Protocol & Multi-Subscription Health**: Supports Clash YAML, Base64 subscriptions, single/batch share URIs (`VLESS`, `Trojan`, `VMess`, `Shadowsocks`, `Hysteria2`, `SOCKS5`, `HTTP`), manual SOCKS5/HTTP entry, and one-tap TCP latency testing. Tracks `subscription-userinfo` traffic quota and expiration per source, filters pseudo info nodes, deduplicates identical endpoints, auto-refreshes stale (>24h) subscriptions on foreground, and guards against abnormal node-count drops.
- **Local VPN Port Scanner**: Scans `127.0.0.1` ports `1–65535` (automatically skipping AppRoute's embedded port `10808`), verifies real Google `generate_204` connectivity, and lets you add verified local SOCKS5/HTTP VPN ports as a regular node or Default Fallback in one tap.
- **Hot Reload & Active Flow Termination**: Changing an app's mode or outbound node notifies the extension via `sendProviderMessage` to reload configuration and immediately close existing connections for that Bundle ID.
- **Exit Passport & Traffic Statistics**: Displays per-app outbound policies and cumulative upload/download traffic, plus node-level traffic totals. Run real HTTPS exit probes through `sing-box` (`ipwho.is`) directly from the extension to inspect actual exit IP, country/city, and latency.
- **Single-Source Identifier Config & Built-in Diagnostics**: Configure Bundle IDs, App Group, and `VPNUUID` once in `approute.config.json` (or pass overrides in GitHub Actions); built-in self-check verifies `.appex` integrity, App Group sharing, MDM status, and real-time flow logs.

---

## Prerequisites

Make sure you have the following ready before building and deploying:

| Requirement | Details |
| --- | --- |
| **iOS Device** | **Physical device running iOS 17.0+** (`NEPacketTunnelProvider` cannot run end-to-end on the iOS Simulator). |
| **Signing Certificate & Provisioning Profiles** | Create **explicit App IDs** (⚠️ **Wildcard `*` profiles are NOT supported**) for BOTH the host app and `AppRouteProxy.appex`, enable both entitlements below on both App IDs, and regenerate their profiles:<br>1. `com.apple.developer.networking.networkextension` (`packet-tunnel-provider`)<br>2. `com.apple.security.application-groups` (bound to the **same** App Group ID)<br>⚠️ Free personal Apple ID certificates do **not** include `packet-tunnel-provider`. A paid Apple Developer account or a certificate/profile with NetworkExtension capabilities is required. |
| **MDM Platform** | Apple requires Per-App Packet Tunnel VPN to be deployed via an MDM `com.apple.vpn.managed.applayer` (`ProviderType = packet-tunnel`) profile with target apps managed and mapped to the same `VPNUUID`.<br>Recommended: **[ManageEngine Mobile Device Manager Plus Cloud](https://www.manageengine.com/mobile-device-management/free-mdm-software.html)** (free forever for up to 25 devices, cloud-hosted; APNs push cert only requires a regular free Apple ID and is valid for 1 year). |
| **Proxy Nodes / Subscriptions** | At least one working subscription URL (Clash YAML / Base64), share URI (VLESS / Trojan / VMess / SS / Hysteria2 / SOCKS5 / HTTP), or an active local proxy port. |
| **Build Environment (choose one)** | - **Option A (Recommended, no Mac required)**: Use the included GitHub Actions workflow to build an unsigned IPA.<br>- **Option B (Local macOS)**: Xcode 16+, Go 1.24+, Python 3, `xcodegen`, `gomobile`. |

---

## Step-by-Step Setup Guide

### Step 1: Configure Identifiers in One Place

All identifiers are managed centrally in [`approute.config.json`](approute.config.json):

```json
{
  "mainBundleId": "com.approute.ios",
  "proxyBundleId": "com.approute.ios.proxy",
  "appGroupId": "group.com.approute.ios",
  "vpnUUID": "F1E2D3C4-AAAA-4BBB-8CCC-DDDDEEEEFFFF"
}
```

#### Field Reference & How to Obtain Each Value

| Field | Purpose | How to Configure / Obtain |
| --- | --- | --- |
| **`mainBundleId`** | Host app Bundle ID | Enter the explicit Bundle ID created for the **host app** in the [Apple Developer Portal](https://developer.apple.com/account/resources/identifiers/list) (or your provisioning profile), e.g. `com.yourname.approute`, with **Network Extensions** and **App Groups** enabled. |
| **`proxyBundleId`** | Proxy extension (`AppRouteProxy.appex`) Bundle ID | Enter the explicit Bundle ID created for the **Network Extension**. It must start with `mainBundleId.` (typically `<mainBundleId>.proxy`, e.g. `com.yourname.approute.proxy`) and also have **Network Extensions** and **App Groups** enabled. |
| **`appGroupId`** | Shared container ID for config, traffic stats & logs | **Must start with `group.`** (e.g. `group.com.yourname.approute`):<br>1. **Your own Apple Developer account**: Register a Group ID under [Apple Developer → Identifiers → App Groups](https://developer.apple.com/account/resources/identifiers/list/applicationGroup), enable **App Groups** on both host and extension App IDs bound to that same Group ID, and **regenerate** both provisioning profiles.<br>2. **Existing certificate / profile**: Copy the exact `com.apple.security.application-groups` value from your `.mobileprovision` file (must match for both host app and extension). |
| **`vpnUUID`** | Unique UUID linking the Per-App VPN payload to managed apps (**never hardcoded inside the app or extension binary**, used only by `.mobileconfig`) | Standard UUID format:<br>1. If you use **ManageEngine's native Per-App VPN form** in Step 4, ManageEngine manages app association automatically — **leave this as default**.<br>2. If you use another MDM and upload `AppRoute-PerAppVPN.mobileconfig`, keep the default or generate a new uppercase UUID via `uuidgen`. |

- **No repo edits needed for CI**: When triggering **Run workflow** manually in GitHub Actions (Step 2), you can enter `main_bundle_id`, `proxy_bundle_id` (required if your extension suffix is not `.proxy`), and `app_group_id` directly in the workflow form to override defaults for that build.
- **Auto-sync**: Running `python3 scripts/sync-config.py` (automatically executed by GitHub Actions) updates `project.yml`, `AppRoute.entitlements`, `AppRouteProxy.entitlements`, and `mdm/AppRoute-PerAppVPN.mobileconfig`.

---

### Step 2: Build the Unsigned IPA & MDM Profile

#### Option A: GitHub Actions Cloud Build / Releases (Recommended)

1. **Most reliable (recommended)**: Fork or push this repository, open **Actions** → **Build iOS IPA** → click **Run workflow**, and enter your `main_bundle_id`, `proxy_bundle_id` (if not `.proxy`), and `app_group_id`. CI will build an unsigned IPA whose embedded entitlements match your profiles cleanly.
2. **Quick download**: You can also download the generic `AppRoute-unsigned.ipa` from **Releases** (pushing any `v*` tag such as `v0.1` automatically publishes a Release); see Step 3 for re-signing prerequisites.
3. Both the Actions artifact (`AppRoute-unsigned-ipa`) and Release assets include:
   - `AppRoute-unsigned.ipa`
   - `AppRoute-PerAppVPN.mobileconfig` (synced with your Bundle IDs and `VPNUUID`, for non-ManageEngine MDMs)

#### Option B: Local macOS Build

```bash
# 1. Sync project.yml, entitlements, and mobileconfig from approute.config.json
python3 scripts/sync-config.py

# 2. Install gomobile/gobind and build the sing-box xcframework (Go 1.24 compatible)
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

# 3. Generate and open the Xcode project
brew install xcodegen
xcodegen generate
open AppRoute.xcodeproj
```

> Note: `go get` temporarily updates `Core/go.mod` / `Core/go.sum` so `gomobile bind` works under Go 1.24; you do not need to commit that change.

Select your Signing Team and Provisioning Profiles for both `AppRoute` and `AppRouteProxy` in Xcode, then build and install to your device.

---

### Step 3: Sign, Install & Run Initial Self-Check (Copy Real IDs Before MDM)

1. **Sign & Install (Cloud Build Path)**:
   - Sign `AppRoute-unsigned.ipa` with a signer that supports both the host app and App Extensions:
     - Sign the host app with your host Bundle ID provisioning profile.
     - Sign `PlugIns/AppRouteProxy.appex` with your extension Bundle ID provisioning profile.
     - ⚠️ **Do NOT enable "Remove PlugIns"** — stripping `.appex` breaks the proxy extension.
   - Install the signed IPA onto your iPhone.

> **💡 Prerequisites for Direct Re-Signing of the Generic IPA**:
> - `Shared/AppRouteConfig.swift` prioritizes reading the real App Group and Bundle IDs from `embedded.mobileprovision` at runtime.
> - However, the generic IPA already embeds default entitlements (`group.com.approute.ios`). Direct re-signing without rebuilding only works if your signing tool **(1) keeps `PlugIns/`**, **(2) assigns the extension provisioning profile to `.appex`**, and **(3) rewrites `com.apple.security.application-groups` in both binaries' entitlements to the same App Group ID**.
> - If installation fails or diagnostics report `App Group 共享: 失败 ❌`, build a matched IPA via **Step 2 Option A (`Run workflow`)** with your own identifiers.

2. **Open AppRoute First & Copy Real Identifiers**:
   - Launch **AppRoute** on your iPhone. On the **概览 (Overview)** tab, tap the **top-right slider icon (`诊断与高级设置` / Diagnostics)**, or tap **"查看环境自检与接入指引"** on the main card.
   - Confirm both baseline checks pass:
     - **内嵌扩展 (`.appex`)**: `已保留 ✅`
     - **App Group 共享**: `正常 ✅`
   - **Write down the actual `主 Bundle ID` (Main Bundle ID) and `扩展 Bundle ID` (Extension Bundle ID)** shown here so you can copy them verbatim into ManageEngine in Step 4. Seeing the badge **`待配置 MDM`** on the Overview card is expected at this point.

---

### Step 4: Deploy Per-App VPN via ManageEngine MDM

Recommended platform: **[ManageEngine Mobile Device Manager Plus Cloud](https://www.manageengine.com/mobile-device-management/free-mdm-software.html)** (permanently free for up to 25 devices; new cloud accounts start with a 30-day enterprise trial and automatically transition to the Free Edition afterward).

#### 4.1 Sign Up & Upload APNs Certificate
1. Sign up on the [ManageEngine Mobile Device Manager Plus Free Edition page](https://www.manageengine.com/mobile-device-management/free-mdm-software.html) and open the Cloud console.
2. Go to **Enrollment → Apple → APNs Certificate** and download the CSR file.
3. Sign in to the [Apple Push Certificates Portal](https://identity.apple.com/pushcert/) with **any regular Apple ID** (a paid developer account is not needed for APNs), upload the CSR, and download the generated `.pem` push certificate (valid for 1 year).
4. Upload the `.pem` certificate back to ManageEngine to enable iOS management.

#### 4.2 Enroll Your iPhone
1. In ManageEngine, go to **Enrollment → Devices → Enroll Device → iOS / iPadOS** and send an enrollment invite to your email (or scan the QR code).
2. Open the invite link in Safari on your iPhone to download the MDM enrollment profile.
3. Open iPhone **Settings → General → VPN & Device Management**, install the ManageEngine MDM profile, and trust it.
4. Verify in **Device Management → Devices** that your iPhone appears as **Managed**.

#### 4.3 Add Target Apps to the App Repository
> **Notes**:
> - iOS only routes traffic through `NEPacketTunnelProvider` for **Managed Apps** associated with a Per-App VPN profile.
> - **Safari is a built-in system app and cannot be added via App Repository**; Safari routing is controlled solely by **`Safari Domains`** in Step 4.4 and applies only to the listed domains.

1. Go to **Device Management → App Repository → Add App → Apple Store App**.
2. Search for and add each app you want to route individually (e.g., Chrome, Edge, Telegram, YouTube, ChatGPT) to the repository.

#### 4.4 Create & Configure the iOS Per-App VPN Profile (All Fields)
When using ManageEngine, **always use its native Per-App VPN form** so you can link App Repository apps directly (the build artifact `AppRoute-PerAppVPN.mobileconfig` is intended for other MDMs such as Jamf, SimpleMDM, or MicroMDM where Custom Configuration supports app-to-`VPNUUID` mapping).

1. Go to **Device Management → Profiles → Create Profile → Apple (iOS / iPadOS)**.
2. Enter a profile name (e.g., `AppRoute Per-App VPN`) and click **Continue**.
3. Select **Per-App VPN** from the left policy list and fill in **every field** using the exact IDs from Step 3:

| ManageEngine Field | Value / Selection | Notes |
| --- | --- | --- |
| **Connection Name** | `AppRoute Per-App Router` (customizable) | Display name shown in iOS VPN settings |
| **Connection Type** | **`Custom SSL`** | Required for custom Network Extensions |
| **Identifier** (Host App Bundle ID / `VPNSubType`) | Your **Main Bundle ID** from Step 3 (default: `com.approute.ios`) | Must exactly match the signed host app Bundle ID |
| **Provider Bundle Identifier** (Extension Bundle ID) | Your **Extension Bundle ID** from Step 3 (default: `com.approute.ios.proxy`) | Must exactly match `AppRouteProxy.appex` (**critical — do not leave blank**) |
| **Provider Type** | **`Packet Tunnel`** (`packet-tunnel`) | ⚠️ Must be **Packet Tunnel** (50 MB extension memory budget; do not select App Proxy) |
| **Server Name / IP Address** | `127.0.0.1` | Placeholder address; actual routing is handled by embedded `sing-box` |
| **Authentication Type / Account / Password** | `Password` (if required, enter any placeholder such as `approute`) | Not used by the extension for authentication |
| **Connect Automatically / On-Demand Match App** | **Enabled** (matches `.mobileconfig` default) | Automatically wakes the extension when a linked app opens; toggling the **AppRoute Master Switch** automatically attempts to enable/disable system On-Demand as well. If MDM locks On-Demand when you turn the Master Switch OFF, the extension stops `sing-box` and switches to pure direct passthrough; to completely release flows for another VPN, toggle Connect On Demand off once in iOS **Settings → VPN → AppRoute** |
| **Safari Domains** (optional, recommended for first test) | `ip.sb`, `ifconfig.me`, `httpbin.org`, `api.ipify.org` | Routes Safari requests only for these domains — handy for quick verification |
| **Proxy** | **`None`** (disabled / blank) | Routing is handled inside AppRoute; do not layer an MDM proxy here |
| **Custom Data** | Leave empty | Config and rules are shared via App Group |

4. In the **Associated Apps / Add App** section of the policy, click **Add App**, select the target apps added in Step 4.3, then click **Save** → **Publish**.
   - For additional console details, see the [ManageEngine MDM Help Center](https://www.manageengine.com/mobile-device-management/help/).

#### 4.5 Distribute the Profile & Managed Apps to Your iPhone
1. Go to **Device Management → Devices** and select your iPhone.
2. Click **Actions → Associate Profile**, select `AppRoute Per-App VPN`, and push it to the device.
3. Click **Actions → Distribute Apps** and distribute the target apps from Step 4.3 to your iPhone:
   - If an app is already installed on your iPhone, iOS will prompt to allow ManageEngine to manage it — tap **Manage** to convert it seamlessly without losing app data.
4. Wait a few seconds, return to AppRoute, and proceed to Step 5.

---

### Step 5: Import Nodes, Configure Routing & Turn On Master Switch

#### 5.1 Import Nodes & Test Latency
Open the **节点 (Nodes)** tab (or use the top-right **`+`** menu / Quick Actions on the **概览 (Overview)** tab):
1. **Import Nodes**: Tap **导入订阅 (Import Subscription)** to:
   - Fetch an `http(s)` Clash YAML / Base64 subscription or single share URI, inspect the parsing health preview (filtered pseudo-nodes and duplicates), and confirm import;
   - Paste batch share URIs or raw Clash YAML text;
   - Tap **扫描本机端口 (Scan Local VPN)** to discover active `127.0.0.1` SOCKS5/HTTP VPN ports verified against Google `generate_204`, with one-tap add as Default Fallback;
   - Manually add a LAN or custom SOCKS5/HTTP proxy node.
2. **Test Latency**: Tap **全部测速 (Test All)** at the top of the **节点 (Nodes)** tab to measure TCP handshake latency.
3. **Subscription Health**: The **订阅健康** section shows per-source quota usage, remaining data, expiration countdown, cleanup counts, and last update time. Foreground auto-update refreshes sources older than 24h and protects against sudden abnormal node drops.

#### 5.2 Configure Per-App Rules & Rule Sets
Open the **分流 (Rules)** tab (fresh installs pre-populate 4 sample rules: Safari/Chrome/Edge enabled as Direct, Telegram disabled):
1. **Add / Edit App Rules**: Tap **`+ 添加`** in the top-right corner (or Overview Quick Action **添加分流**), pick from categorized app presets or enter any custom Bundle ID.
2. **Choose Route Mode & Outbound Node per App**:
   - Enable the app's toggle;
   - Select one of 3 modes:
     - **直连 (`DIRECT`)**: Always connect directly;
     - **规则分流 (`RULE`)**: Split using the Shadowrocket `.conf` ruleset (CN domains / `GEOIP,CN` go direct, overseas traffic uses the bound node);
     - **全部代理 (`GLOBAL`)**: Route all traffic from this app through the bound node;
   - Pick the outbound node (changes automatically terminate existing flows for that app).
3. **Manage Shadowrocket `.conf` Rule Sets (Optional)**: Tap **小火箭分流规则集 → 管理** on the **分流** tab. `sr_top500_whitelist` + `GEOIP,CN` is built in offline; you can switch to online presets (`lazy.conf`, `sr_cnip.conf`, ad-block whitelist) or import custom `.conf` rules via URL, the Files app, or pasted text.
4. **Default Fallback Policy (Optional)**: Set how disabled rules or unconfigured managed apps are routed (`DIRECT`, `RULE`, or `GLOBAL` with a chosen node or local VPN port).

#### 5.3 Turn On the Master Switch & Verify Core
1. Switch back to the **概览 (Overview)** tab and confirm the status badge no longer says `待配置 MDM` (tap the top-right refresh icon if needed).
2. **Turn ON `AppRoute 总开关` (Master Switch)** — ⚠️ it defaults to OFF on fresh installs; `sing-box` and the action buttons only activate once enabled.
3. Tap **唤醒扩展 (Wake Extension)** (or **重新连接** if connected), then tap **检测内核 (Check Core)** and verify the reply:
   `扩展已响应: pong (总开关开启, sing-box运行中, N节点)`.
4. Open the top-right slider (**诊断与高级设置**) at any time to verify `MDM Provider ID` matches `扩展 Bundle ID` and `最近断开 / 报错` shows `无`.

---

### Step 6: Verify End-to-End Routing

1. **Exit Passport Probe**: On the **概览 (Overview)** tab, inspect each enabled app's route and traffic in the **出口分身 (Exit Passport)** section, then tap **验证出口** (or the menu's **验证全部出口**) to probe the real outbound IP, country/city, and latency via `ipwho.is`.
2. **Live App Verification**:
   - Launch a managed target app (or open `https://ip.sb` in Safari if configured in `Safari Domains`);
   - Switch back to AppRoute and open the **日志 (Logs)** tab (filter by All / Proxy / Direct, or tap **同步扩展最新日志**) to confirm real-time flows matching your Bundle ID and target node;
   - Check the **节点 (Nodes)** tab for per-node traffic totals and probed regions.

---

## Project Structure

```text
AppRoute-iOS/
├── approute.config.json                    # Single source of truth (Bundle ID / App Group / VPNUUID)
├── scripts/
│   └── sync-config.py                      # Pre-build identifier sync script
├── .github/workflows/build-ipa.yml         # GitHub Actions CI for tests, unsigned IPA & .mobileconfig
├── AppRoute/                               # SwiftUI host app & AppIcon assets
│   ├── AppRouteApp.swift                   # App entry point
│   ├── ContentView.swift                   # 4-tab main UI (Overview/Rules/Nodes/Logs) & Diagnostics sheet
│   ├── AppRouteSheets.swift                # Subscription import, local VPN scanner, manual node & rule sheets
│   ├── RuleConfigSheet.swift               # Shadowrocket .conf ruleset management UI
│   ├── TrafficAndSubscriptionViews.swift   # Exit Passport, traffic usage & Subscription Health views
│   ├── GlassTheme.swift                    # Theme & styling components
│   ├── AppRoute.entitlements               # Host app entitlements (auto-synced)
│   ├── Info.plist
│   └── Assets.xcassets/
├── AppRouteProxy/                          # NEPacketTunnelProvider Network Extension (.appex, 50MB ceiling)
│   ├── PacketTunnelProvider.swift          # Per-App Packet Tunnel L3 I/O loop, hot reload & core lifecycle
│   ├── TrafficTracker.swift                # Per-app and per-node traffic accounting
│   ├── AppRouteProxy.entitlements          # Extension entitlements (auto-synced)
│   └── Info.plist
├── Shared/                                 # Shared config, traffic stats & flow log store
│   └── AppRouteConfig.swift
├── Core/                                   # Embedded Go (gVisor + sing-box) core, parser, rules & probe
│   ├── core.go                             # sing-box lifecycle, 50MB memory limits & TCP latency test
│   ├── tun_engine.go                       # gVisor L3/L4 stack, per-app outbound dialing, SNI/Host sniffing & UDP circuit breaker
│   ├── dns.go                              # In-process split-DNS (AliDNS/DNSPod + proxied DoH + IP->domain cache)
│   ├── parser.go                           # Multi-protocol subscription & share URI parser
│   ├── subscription_report.go              # Pseudo-node filtering & endpoint deduplication
│   ├── rules.go                            # Shadowrocket .conf compiler & sing-box rule_set injection
│   ├── scanner.go                          # Local 1–65535 proxy port scanner with Google 204 check
│   ├── probe.go                            # Real outbound HTTPS exit IP / region probe
│   ├── assets/                             # Embedded default rules & CN IPv4 CIDR list
│   │   ├── default_shadowrocket.conf
│   │   └── cn_ipv4.txt
│   └── go.mod
├── mdm/                                    # Per-App VPN mobileconfig template (auto-synced)
│   └── AppRoute-PerAppVPN.mobileconfig
└── project.yml                             # XcodeGen specification (auto-synced)
```

---

## Troubleshooting

- **`.appex` missing in diagnostics (`缺失 ❌`)**: Your signing tool stripped `PlugIns/`. Disable "Remove PlugIns" and re-sign.
- **App Group sharing failed (`失败 ❌`)**: Confirm both host and extension use explicit App IDs bound to the exact same App Group ID. If direct re-signing of the generic IPA fails, build a matched IPA via GitHub Actions `Run workflow` with your `main_bundle_id`, `proxy_bundle_id`, and `app_group_id` (or run `python3 scripts/sync-config.py` before building locally).
- **Overview card shows `待配置 MDM`**: The MDM Per-App VPN profile has not been pushed yet, or its `Identifier` (`VPNSubType`) / `Provider Bundle Identifier` does not match the real Bundle IDs shown in Diagnostics (Step 3).
- **No "Wake Extension / Check Core" buttons or all traffic stays `DIRECT`**: Turn ON the **`AppRoute 总开关` (Master Switch)** on the Overview tab (OFF by default on fresh installs) and confirm the target app rule is enabled with a proxy node selected.
- **Orange banner saying On-Demand is still enabled after turning off Master Switch**: MDM locked `On-Demand` ON. AppRoute has stopped proxying and switched to direct passthrough; to completely release flows (e.g., to use another VPN), turn off "Connect On Demand" once in iOS **Settings → VPN → AppRoute**, or disable On-Demand in your ManageEngine profile and republish.
- **Target app traffic not intercepted**: Confirm the app was converted to a Managed App via ManageEngine **Distribute Apps** (tap **Manage** when prompted) and linked in the Per-App VPN policy.
- **Safari does not route or only routes certain sites**: Safari is a built-in system app and cannot be linked via App Repository; it only routes domains explicitly listed in **`Safari Domains`** inside the Per-App VPN policy.
- **App bypasses proxy over UDP/QUIC**: Open the top-right slider (**诊断与高级设置**) and keep **拦截 UDP 443** enabled (enabled by default) to force HTTP/3 / QUIC fallback to TCP.
