# AppRoute-iOS

[简体中文](README.md) | English

A **per-app (Bundle ID) multi-node proxy router** for iOS powered by Apple's official `NEAppProxyProvider` (Per-App VPN) and an embedded `sing-box` Go core.

Assign different outbound proxy nodes to individual iOS apps (such as Safari, Chrome, Edge, Telegram, YouTube, ChatGPT, etc.). Traffic from disabled rules or unconfigured apps falls back to **`DIRECT`** by default.

---

## Key Features

- **Per-App (Bundle ID) Routing**: Bind each app to its own outbound node. Disabled or unmatched apps default to `DIRECT`.
- **Embedded `sing-box` Core**: Compiles `sing-box` (v1.11) into `AppRouteCore.xcframework` via `gomobile`, tuned with a strict 30MB soft memory limit and aggressive GC to stay safely under iOS NetworkExtension's 50MB Jetsam ceiling.
- **Multi-Protocol & Subscription Parsing**: Supports Clash YAML subscriptions, Base64 subscriptions, and single/batch share URIs (`VLESS`, `Trojan`, `VMess`, `Shadowsocks`, `Hysteria2`, `SOCKS5`, `HTTP`), plus manual SOCKS5/HTTP node entry and one-tap TCP handshake latency testing.
- **Hot Reload & Active Flow Termination**: Switching an app's outbound node notifies the extension via `sendProviderMessage` to reload configuration and immediately close existing connections for that Bundle ID.
- **QUIC Fallback Control**: Optional UDP 443 blocking to force HTTP/3 (QUIC) traffic to fall back to TCP through the proxy.
- **Single-Source Identifier Config**: Configure Bundle IDs, App Group, and `VPNUUID` once in `approute.config.json` (or pass overrides in GitHub Actions). A pre-build script syncs all project/entitlements/MDM files automatically, and Swift reads them from `Info.plist` at runtime.
- **Built-in Diagnostics & Flow Logs**: Automatically verifies `.appex` integrity, App Group read/write access, and `NEAppProxyProviderManager` / MDM status, with real-time intercepted flow logs.

---

## Roadmap

- [ ] **Fallback to Specified Proxy Port**: Currently, disabled rules and unmatched traffic only fall back to `DIRECT`. Planned support for a configurable fallback proxy port (e.g., a local port exposed by a global VPN app such as Shadowrocket), enabling per-app routing for selected apps while keeping all other traffic on the global VPN.
- [ ] **Local VPN Port Discovery & Detection**: Explore automatic detection of local proxy listening ports (HTTP / SOCKS5) opened by active VPN clients on the device, as well as investigating detection and compatibility approaches for VPN clients that operate in TUN-only mode without exposing a local proxy port.

---

## Prerequisites

Make sure you have the following ready before building and deploying:

| Requirement | Details |
| --- | --- |
| **iOS Device** | **Physical device running iOS 17.0+** (`NEAppProxyProvider` cannot run end-to-end on the iOS Simulator). |
| **Signing Certificate & Provisioning Profiles** | Must include both entitlements:<br>1. `com.apple.developer.networking.networkextension` (`app-proxy-provider`)<br>2. `com.apple.security.application-groups`<br>⚠️ Free personal Apple ID certificates do **not** include `app-proxy-provider`. A paid Apple Developer account or a certificate/profile with NetworkExtension capabilities is required for both the host app and `AppRouteProxy.appex`. |
| **MDM Platform** | Apple requires `NEAppProxyProvider` (Per-App VPN) to be deployed via an MDM `com.apple.vpn.managed.applayer` profile with target apps managed and mapped to the same `VPNUUID`.<br>Recommended: **[ManageEngine Mobile Device Manager Plus Cloud](https://www.manageengine.com/mobile-device-management/free-mdm-software.html)** (free forever for up to 25 devices, cloud-hosted). |
| **Proxy Nodes / Subscriptions** | At least one working subscription URL (Clash YAML / Base64) or share URI (VLESS / Trojan / VMess / SS / Hysteria2 / SOCKS5 / HTTP). |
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
| **`mainBundleId`** | Host app Bundle ID | Enter the Bundle ID created for the **host app** in the [Apple Developer Portal](https://developer.apple.com/account/resources/identifiers/list) (or your provisioning profile), e.g. `com.yourname.approute`. Ensure both **Network Extensions** and **App Groups** capabilities are enabled. |
| **`proxyBundleId`** | Proxy extension (`AppRouteProxy.appex`) Bundle ID | Enter the Bundle ID created for the **Network Extension**. It must be prefixed with `mainBundleId.` (typically `<mainBundleId>.proxy`, e.g. `com.yourname.approute.proxy`) and also have **Network Extensions** and **App Groups** enabled. |
| **`appGroupId`** | Shared container ID for passing config & logs between the host app and extension | **Must start with `group.`** (e.g. `group.com.yourname.approute`):<br>1. **Your own Apple Developer account**: Go to [Apple Developer → Identifiers → App Groups](https://developer.apple.com/account/resources/identifiers/list/applicationGroup) to register a Group ID, then enable **App Groups** on both the host and extension App IDs, bind both to that same Group ID, and regenerate their provisioning profiles.<br>2. **Existing certificate / provisioning profile**: Copy the exact `com.apple.security.application-groups` value from your `.mobileprovision` file (must match for both host app and extension). |
| **`vpnUUID`** | Unique UUID linking the Per-App VPN payload to managed apps (**never hardcoded inside the app or extension binary**, used only by MDM) | Standard UUID format:<br>1. If you use **ManageEngine's native Per-App VPN form** in Step 4, ManageEngine generates and manages app association automatically — **leave this as the default value**.<br>2. If you upload the generated `AppRoute-PerAppVPN.mobileconfig` directly, you can keep the default or generate a new uppercase UUID via `uuidgen`. |

You only need to edit this **single file** (if you plan to download the generic unsigned IPA and re-sign it with a custom Bundle ID using a signing tool, **you can even skip this step** — both the host app and extension automatically read the real App Group from the signed `embedded.mobileprovision` and detect the re-signed Bundle IDs at runtime):
- **Pre-build auto-sync**: Running `python3 scripts/sync-config.py` (automatically executed by GitHub Actions) updates `project.yml`, `AppRoute.entitlements`, `AppRouteProxy.entitlements`, and `mdm/AppRoute-PerAppVPN.mobileconfig`.
- **Runtime auto-detection**: Swift code (`Shared/AppRouteConfig.swift`) prioritizes reading the real `App Group` from `embedded.mobileprovision` and real Bundle IDs from the signed bundle (falling back to `Info.plist`), so **a single unsigned IPA can be re-signed with different certificates/Bundle IDs without rebuilding**.
- **No repo edits needed for CI**: When triggering **Run workflow** manually in GitHub Actions, you can pass `main_bundle_id`, `app_group_id`, etc. directly in the form to override defaults for that build.

---

### Step 2: Build the Unsigned IPA & Matching MDM Profile

#### Option A: GitHub Actions Cloud Build / Releases (Recommended)

1. Download the latest `AppRoute-unsigned.ipa` directly from the repository's **Releases** page (pushing any `v*` tag such as `v0.1` automatically builds and publishes a Release).
2. To trigger a custom build: Fork or push this repository, go to **Actions** → **Build iOS IPA** → **Run workflow** (optionally fill in your `main_bundle_id` and `app_group_id` directly in the workflow inputs).
3. Both the Actions artifact (`AppRoute-unsigned-ipa`) and Release assets include:
   - `AppRoute-unsigned.ipa`
   - `AppRoute-PerAppVPN.mobileconfig` (already synced with your Bundle IDs and `VPNUUID`)

#### Option B: Local macOS Build

```bash
# 1. Sync project.yml, entitlements, and mobileconfig from approute.config.json
python3 scripts/sync-config.py

# 2. Build the embedded sing-box xcframework with gomobile
go install golang.org/x/mobile/cmd/gomobile@latest
go install golang.org/x/mobile/cmd/gobind@latest
cd Core
go mod tidy
gomobile init
gomobile bind -target=ios/arm64 -iosversion=17.0 -tags="with_quic,with_utls" -ldflags="-s -w" -o AppRouteCore.xcframework .
cd ..

# 3. Generate and open the Xcode project
brew install xcodegen
xcodegen generate
open AppRoute.xcodeproj
```

Select your Signing Team and Provisioning Profiles for both `AppRoute` and `AppRouteProxy` in Xcode, then build and install to your device.

---

### Step 3: Sign & Install the IPA (Cloud Build Path)

1. Sign `AppRoute-unsigned.ipa` using a signer that supports both the host app and embedded App Extensions:
   - Sign the host app with your host Bundle ID provisioning profile.
   - Sign `PlugIns/AppRouteProxy.appex` with your extension Bundle ID provisioning profile.
   - ⚠️ **Do NOT enable "Remove PlugIns"** — removing `.appex` will break the proxy extension.
2. Install the signed IPA onto your iPhone.

> **💡 Direct Re-Sign Workflow (No Code Edits, No Rebuild Needed)**:
> - You can take the generic `AppRoute-unsigned.ipa` directly, change the Bundle ID in your signing tool, and sign & install it (keep PlugIns enabled, and ensure your certificate includes `app-proxy-provider` and `App Groups`).
> - **Everything adapts automatically**: the signing tool updates the `.appex` Bundle ID alongside the host app, both the host app and extension read the real App Group from `embedded.mobileprovision` at runtime, and `VPNUUID` is never hardcoded inside the IPA.
> - After installing, open **AppRoute → Signature Diagnostics & Advanced Settings** to view the actual re-signed **Main Bundle ID**, **Extension Bundle ID**, and **Current App Group**, then copy the Main & Extension Bundle IDs into the ManageEngine Per-App VPN form in Step 4.

---

### Step 4: Deploy Per-App VPN via ManageEngine MDM

Recommended platform: **[ManageEngine Mobile Device Manager Plus Cloud](https://www.manageengine.com/mobile-device-management/free-mdm-software.html)** (permanently free for up to 25 devices; new cloud accounts start with a 30-day enterprise trial and automatically transition to the Free Edition afterward).

#### 4.1 Sign Up & Upload APNs Certificate
1. Sign up on the [ManageEngine Mobile Device Manager Plus Free Edition page](https://www.manageengine.com/mobile-device-management/free-mdm-software.html) and open the Cloud console.
2. Go to **Enrollment → Apple → APNs Certificate** and download the CSR file.
3. Sign in to the [Apple Push Certificates Portal](https://identity.apple.com/pushcert/), upload the CSR, and download the generated `.pem` push certificate.
4. Upload the `.pem` certificate back to ManageEngine to enable iOS management.

#### 4.2 Enroll Your iPhone
1. In ManageEngine, go to **Enrollment → Devices → Enroll Device → iOS / iPadOS** and send an enrollment invite to your email (or scan the QR code).
2. Open the invite link in Safari on your iPhone to download the MDM enrollment profile.
3. Open iPhone **Settings → General → VPN & Device Management**, install the ManageEngine MDM profile, and trust it.
4. Verify in **Device Management → Devices** that your iPhone appears as **Managed**.

#### 4.3 Add Target Apps to the App Repository
> **Note**: iOS only routes traffic through `NEAppProxyProvider` for **Managed Apps** associated with a Per-App VPN profile.

1. Go to **Device Management → App Repository → Add App → Apple Store App**.
2. Search for and add each app you want to route individually (e.g., Chrome, Edge, Telegram, YouTube, ChatGPT) to the repository.

#### 4.4 Create & Configure the iOS Per-App VPN Profile (All Fields)
Using ManageEngine's native **Per-App VPN** policy form is recommended so you can bind apps from the App Repository directly (alternatively, you can upload the generated `AppRoute-PerAppVPN.mobileconfig` under Custom Configuration; see note below):

1. Go to **Device Management → Profiles → Create Profile → Apple (iOS / iPadOS)**.
2. Enter a profile name (e.g., `AppRoute Per-App VPN`) and click **Continue**.
3. Select **Per-App VPN** from the left policy list and fill in **every field** carefully (do not omit `Identifier`, `Provider Bundle Identifier`, or `Provider Type`):

| ManageEngine Field | Value / Selection | Notes |
| --- | --- | --- |
| **Connection Name** | `AppRoute Per-App Router` (customizable) | Display name shown in iOS VPN settings |
| **Connection Type** | **`Custom SSL`** | Required for custom Network Extensions |
| **Identifier** (Host App Bundle ID / `VPNSubType`) | Your `mainBundleId` (default: `com.approute.ios`) | Must exactly match the signed host app Bundle ID |
| **Provider Bundle Identifier** (Plugin / Proxy Extension ID) | Your `proxyBundleId` (default: `com.approute.ios.proxy`) | Must exactly match `PlugIns/AppRouteProxy.appex` Bundle ID (**critical — do not leave blank**) |
| **Provider Type** | **`App Proxy`** (`app-proxy`) | ⚠️ Must be **App Proxy** (not Packet Tunnel), as this project uses `NEAppProxyProvider` |
| **Server Name / IP Address** | `127.0.0.1` | Placeholder address; actual routing is handled by the embedded `sing-box` core |
| **Authentication Type / Account / Password** | `Password` (if required, enter any placeholder such as `approute`) | Not used by the extension for authentication |
| **Connect Automatically / On-Demand Match App** | **Enabled** | Automatically wakes `AppRouteProxy` when a linked app opens |
| **Safari Domains** (optional, recommended for testing) | `ip.sb`, `ifconfig.me`, `httpbin.org`, `api.ipify.org` | Lets you test extension wakeup immediately via Safari (`https://ip.sb`) |
| **Proxy** | **`None`** (disabled / blank) | Routing is handled inside AppRoute; do not layer an MDM HTTP/SOCKS proxy here |
| **Custom Data** | Leave empty | Config and rules are shared via App Group |

4. In the **Associated Apps / Add App** section of the policy, click **Add App**, select the target apps added in Step 4.3, then click **Save** → **Publish**.
   - **Alternative (`.mobileconfig` upload)**: You can also upload the build artifact `AppRoute-PerAppVPN.mobileconfig` (which already contains all the fields above) via **Profiles → Create Profile → Apple → Custom Configuration**. However, using the native **Per-App VPN** form makes linking App Repository apps much easier.
   - For additional console details, see the [ManageEngine MDM Help Center](https://www.manageengine.com/mobile-device-management/help/).

#### 4.5 Distribute the Profile & Managed Apps to Your iPhone
1. Go to **Device Management → Devices** and select your iPhone.
2. Click **Actions → Associate Profile**, select `AppRoute Per-App VPN`, and push it to the device.
3. Click **Actions → Distribute Apps** and distribute the target apps from Step 4.3 to your iPhone:
   - If an app is already installed on your iPhone, iOS will prompt to allow ManageEngine to manage it — tap **Manage** to convert it seamlessly without losing app data.
4. Once pushed, open `https://ip.sb` in Safari (if `SafariDomains` was configured) or launch any associated managed app to verify on-demand extension wakeup.

---

### Step 5: Run Built-In Self-Check

Open **AppRoute** on your iPhone and expand **Signature Diagnostics & Advanced Settings**:

- **Embedded Extension (`.appex`)**: `已保留 ✅`
- **App Group Sharing**: `正常 ✅`
- **Main Bundle ID / Extension Bundle ID / MDM Provider ID**: Verify all match your certificate and `.mobileconfig`.
- **Engine Status**: Once the MDM Per-App VPN profile is detected, tap **Wake Extension** and **Check Core** to confirm `pong (sing-box运行中, ...)`.

---

### Step 6: Import Nodes & Configure Per-App Rules

1. **Import Nodes**: Tap **`+`** in the top-left corner (or expand **Proxy Nodes** → **Import Subscription**) to import Clash YAML URLs, share URIs, or manual SOCKS5/HTTP nodes.
2. **Test Latency**: Tap **Test All** in the Proxy Nodes section to measure TCP handshake latency.
3. **Configure App Rules**:
   - Tap **Add App Routing Rule**, pick a preset or enter any app's Bundle ID.
   - Toggle the app switch ON and choose its target node.
   - Apps with the switch OFF or without a rule default to **`DIRECT`**.
   - Switching nodes automatically closes existing flows for that app so the new route takes effect immediately.
4. **Verify Routing**: Use the target app, switch back to AppRoute, and expand **Extension Flow Logs** to inspect the Bundle ID, destination, and actual outbound route.

---

## Project Structure

```text
AppRoute-iOS/
├── approute.config.json                # Single source of truth (Bundle ID / App Group / VPNUUID)
├── scripts/
│   └── sync-config.py                  # Pre-build identifier sync script
├── .github/workflows/build-ipa.yml     # GitHub Actions CI for unsigned IPA & .mobileconfig
├── AppRoute/                           # SwiftUI host app & AppIcon assets
│   ├── AppRouteApp.swift
│   ├── ContentView.swift
│   ├── AppRouteSheets.swift
│   ├── AppRoute.entitlements
│   ├── Info.plist
│   └── Assets.xcassets/
├── AppRouteProxy/                      # NEAppProxyProvider Network Extension (.appex)
│   ├── AppProxyProvider.swift
│   ├── AppRouteProxy.entitlements
│   └── Info.plist
├── Shared/                             # Shared config & flow log store
│   └── AppRouteConfig.swift
├── Core/                               # Embedded Go (sing-box) core & subscription parser
│   ├── core.go
│   ├── parser.go
│   └── go.mod
├── mdm/                                # Per-App VPN mobileconfig template (auto-synced)
│   └── AppRoute-PerAppVPN.mobileconfig
└── project.yml                         # XcodeGen specification (auto-synced)
```

---

## Troubleshooting

- **`.appex` missing in diagnostics**: Your signing tool stripped `PlugIns/`. Disable "Remove PlugIns" and re-sign.
- **App Group sharing failed**: Ensure `appGroupId` in `approute.config.json` matches your provisioning profiles and that `python3 scripts/sync-config.py` ran before generating the Xcode project.
- **MDM profile not detected**: Verify `AppRoute-PerAppVPN.mobileconfig` is pushed via ManageEngine and that `VPNSubType` / `ProviderBundleIdentifier` match the installed app.
- **Target app traffic not intercepted**: Confirm the app is installed/managed via ManageEngine and linked to the same `VPNUUID`.
- **App bypasses proxy over UDP/QUIC**: Keep **Block UDP 443 (QUIC fallback to TCP)** enabled in diagnostics settings.
