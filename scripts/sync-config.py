#!/usr/bin/env python3
"""
Sync AppRoute identifiers from approute.config.json (single source of truth)
into project.yml, entitlements, and the MDM mobileconfig template.

Usage:
  python3 scripts/sync-config.py
  python3 scripts/sync-config.py --main-bundle-id com.example.app --app-group-id group.com.example.app
"""

import argparse
from datetime import datetime, timedelta, timezone
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT / "approute.config.json"


def load_config(args: argparse.Namespace) -> dict:
    if not CONFIG_PATH.exists():
        raise FileNotFoundError(f"Missing config file: {CONFIG_PATH}")
    data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))

    main_bundle_id = (args.main_bundle_id or data.get("mainBundleId") or "").strip()
    if not main_bundle_id:
        raise ValueError("mainBundleId must not be empty")

    proxy_bundle_id = (args.proxy_bundle_id or data.get("proxyBundleId") or "").strip()
    if not proxy_bundle_id or (args.main_bundle_id and not args.proxy_bundle_id):
        proxy_bundle_id = f"{main_bundle_id}.proxy"

    app_group_id = (args.app_group_id or data.get("appGroupId") or "").strip()
    if not app_group_id:
        raise ValueError("appGroupId must not be empty")

    vpn_uuid = (args.vpn_uuid or data.get("vpnUUID") or "F1E2D3C4-AAAA-4BBB-8CCC-DDDDEEEEFFFF").strip()
    bundle_prefix = main_bundle_id.rsplit(".", 1)[0] if "." in main_bundle_id else main_bundle_id

    return {
        "bundleIdPrefix": bundle_prefix,
        "mainBundleId": main_bundle_id,
        "proxyBundleId": proxy_bundle_id,
        "appGroupId": app_group_id,
        "vpnUUID": vpn_uuid,
    }


def write_entitlements(path: pathlib.Path, app_group_id: str) -> None:
    content = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.developer.networking.networkextension</key>
    <array>
        <string>packet-tunnel-provider</string>
    </array>
    <key>com.apple.security.application-groups</key>
    <array>
        <string>{app_group_id}</string>
    </array>
</dict>
</plist>
"""
    path.write_text(content, encoding="utf-8", newline="\n")


def update_project_yml(path: pathlib.Path, cfg: dict) -> None:
    text = path.read_text(encoding="utf-8").replace("\r\n", "\n")

    text = re.sub(
        r"(?m)^(\s*bundleIdPrefix:\s*).*$",
        rf"\g<1>{cfg['bundleIdPrefix']}",
        text,
    )
    text = re.sub(
        r"(?m)^(\s*APPROUTE_MAIN_BUNDLE_ID:\s*).*$",
        rf"\g<1>{cfg['mainBundleId']}",
        text,
    )
    text = re.sub(
        r"(?m)^(\s*APPROUTE_PROXY_BUNDLE_ID:\s*).*$",
        rf"\g<1>{cfg['proxyBundleId']}",
        text,
    )
    text = re.sub(
        r"(?m)^(\s*APPROUTE_APP_GROUP_ID:\s*).*$",
        rf"\g<1>{cfg['appGroupId']}",
        text,
    )
    if cfg.get("buildRevision"):
        text = re.sub(
            r"(?m)^(\s*APPROUTE_BUILD_REVISION:\s*).*$",
            rf'\g<1>"{cfg["buildRevision"]}"',
            text,
        )
    if cfg.get("buildTime"):
        text = re.sub(
            r"(?m)^(\s*APPROUTE_BUILD_TIME:\s*).*$",
            rf'\g<1>"{cfg["buildTime"]}"',
            text,
        )

    # Update AppRoute and AppRouteProxy bundle IDs specifically
    def replace_target_bundle_id(src: str, target_name: str, new_id: str) -> str:
        pattern = rf"(?ms)(^  {target_name}:\n.*?PRODUCT_BUNDLE_IDENTIFIER:\s*)([^\r\n]+)"
        return re.sub(pattern, rf"\g<1>{new_id}", src, count=1)

    text = replace_target_bundle_id(text, "AppRoute", cfg["mainBundleId"])
    text = replace_target_bundle_id(text, "AppRouteProxy", cfg["proxyBundleId"])

    # Update application-groups entries
    text = re.sub(
        r"(?m)(com\.apple\.security\.application-groups:\n\s*-\s*)([^\r\n]+)",
        rf"\g<1>{cfg['appGroupId']}",
        text,
    )

    path.write_text(text, encoding="utf-8", newline="\n")


def update_mobileconfig(path: pathlib.Path, cfg: dict) -> None:
    text = path.read_text(encoding="utf-8").replace("\r\n", "\n")

    def replace_plist_key(src: str, key: str, value: str, count: int = 0) -> str:
        pattern = rf"(<key>{re.escape(key)}</key>\s*<string>)([^<]*)(</string>)"
        return re.sub(pattern, rf"\g<1>{value}\g<3>", src, count=count)

    text = replace_plist_key(text, "VPNUUID", cfg["vpnUUID"], count=1)
    text = replace_plist_key(text, "VPNSubType", cfg["mainBundleId"], count=1)
    text = replace_plist_key(text, "ProviderType", "packet-tunnel", count=1)
    text = replace_plist_key(text, "ProviderBundleIdentifier", cfg["proxyBundleId"], count=1)

    # Update inner and outer PayloadIdentifier while preserving suffixes
    text = re.sub(
        r"(<key>PayloadIdentifier</key>\s*<string>)[^<]*\.applayer(</string>)",
        rf"\g<1>{cfg['mainBundleId']}.applayer\g<2>",
        text,
    )
    text = re.sub(
        r"(<key>PayloadIdentifier</key>\s*<string>)[^<]*\.profile(</string>)",
        rf"\g<1>{cfg['mainBundleId']}.profile\g<2>",
        text,
    )

    path.write_text(text, encoding="utf-8", newline="\n")


def detect_git_build_stamp() -> tuple[str, str]:
    rev_count = "0"
    short_sha = "unknown"
    try:
        rev_count = subprocess.check_output(
            ["git", "rev-list", "--count", "HEAD"],
            cwd=str(ROOT),
            text=True,
        ).strip()
        short_sha = subprocess.check_output(
            ["git", "rev-parse", "--short=7", "HEAD"],
            cwd=str(ROOT),
            text=True,
        ).strip()
    except Exception:
        pass
    cn_tz = timezone(timedelta(hours=8))
    build_time = datetime.now(cn_tz).strftime("%Y-%m-%d %H:%M")
    return f"r{rev_count} ({short_sha})", build_time


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync AppRoute identifiers from approute.config.json")
    parser.add_argument("--main-bundle-id", default="", help="Override mainBundleId")
    parser.add_argument("--proxy-bundle-id", default="", help="Override proxyBundleId")
    parser.add_argument("--app-group-id", default="", help="Override appGroupId")
    parser.add_argument("--vpn-uuid", default="", help="Override vpnUUID")
    parser.add_argument("--stamp-build", action="store_true", help="Stamp git commit revision and build time into project.yml")
    args = parser.parse_args()

    cfg = load_config(args)
    if args.stamp_build:
        cfg["buildRevision"], cfg["buildTime"] = detect_git_build_stamp()

    update_project_yml(ROOT / "project.yml", cfg)
    write_entitlements(ROOT / "AppRoute" / "AppRoute.entitlements", cfg["appGroupId"])
    write_entitlements(ROOT / "AppRouteProxy" / "AppRouteProxy.entitlements", cfg["appGroupId"])
    update_mobileconfig(ROOT / "mdm" / "AppRoute-PerAppVPN.mobileconfig", cfg)

    print("Synced AppRoute identifiers:")
    for k in ("mainBundleId", "proxyBundleId", "appGroupId", "vpnUUID", "buildRevision", "buildTime"):
        if k in cfg:
            print(f"  {k}: {cfg[k]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
