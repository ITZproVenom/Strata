#!/usr/bin/env python3
"""CI-only packaging for the unsigned refresh test from a full source archive.

The upstream 5.0.2 app ships several packaging-only compatibility files that
the Xcode project does not produce. Import only these allowlisted components
from the SHA-pinned public release. The newly compiled app, extensions,
frameworks, and AppIntents metadata are authoritative.
"""
import hashlib
import json
import pathlib
import plistlib
import shutil
import sys
import zipfile

RELEASE_SHA = "e7408a55a73e4769f48afc48716e1ac7dd85b5e4eb541b8e423b20ab239b53d4"
BASE = "Payload/LiveContainer.app/"
FALLBACK_FILES = {
    "Frameworks/InstallerCompatibility.framework/InstallerCompatibility":
        "158cd41e8c65a571c034332dc352799d1035ed0a74b0a690cf99e5cfc1ae04b7",
    "Frameworks/InstallerCompatibility.framework/Info.plist":
        "27412b796ac441ee4a4d8fbfaaf01f6c5e365541fe9b93df9591a0c10c0218b8",
    "Frameworks/StrataFrameGen.dylib":
        "383fa7c20464e39428c93b50e1cea07709018474be1b70ddaefba13d997479d0",
    "Intents.intentdefinition":
        "1ed8b1cd11b2f983d30c7c46b60a2052ed00c6409c35d81c67477fa3120ada10",
    "ViewApp.intentdefinition":
        "55474c19795653ffd14f8fc5c77ff80fd5ea0741ff766bdd92811b199b5a67b7",
}
LEGACY_PLIST_KEYS = {
    "ALTAppGroups": ["group.com.SideStore.SideStore"],
    "INIntentsSupported": ["RefreshAllIntent", "ViewAppIntent"],
    "NSUserActivityTypes": ["RefreshAllIntent", "ViewAppIntent"],
}
REQUIRED_ACTIONS = {
    "RefreshAllAppsWidgetIntent", "RefreshAllIntent",
    "StrataDisconnectTextGateIntent", "StrataFinishRefreshIntent",
    "StrataPrepareRefreshIntent", "StrataRefreshDueIntent",
    "StrataRefreshTextGateIntent", "StrataScheduledRefreshIntent",
    "StrataVPNCanDisconnectIntent",
}
FORBIDDEN_SUFFIXES = {".mobileprovision", ".p12", ".pfx", ".p8", ".key"}


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
    return sha.hexdigest()


def metadata(path, expected):
    require(path.is_dir(), f"Missing generated intent metadata: {path}")
    require((path / "version.json").is_file(), f"Missing generated metadata version: {path}")
    data = json.loads((path / "extract.actionsdata").read_text())
    require(expected <= set(data["actions"]), f"Missing expected current-generation actions: {path}")
    return data


def check_no_credentials(app):
    for path in app.rglob("*"):
        require(path.suffix.lower() not in FORBIDDEN_SUFFIXES,
                f"Unexpected credential or provisioning file in payload: {path.relative_to(app)}")
        require(not path.is_symlink() or path.resolve().is_relative_to(app.resolve()),
                f"Payload symlink escapes bundle: {path.relative_to(app)}")


def package(app, release):
    require(app.is_dir(), "Source-built app missing")
    check_no_credentials(app)
    require(digest(release) == RELEASE_SHA, "Official compatibility IPA checksum mismatch")
    # Validate the current generated metadata first. Never copy a prior
    # release's Metadata.appintents or any prior compiled refresh executable.
    support = app / "Frameworks/SideStoreSupport.framework/Metadata.appintents"
    metadata(support, REQUIRED_ACTIONS)
    root = app / "Metadata.appintents"
    if root.exists():
        metadata(root, REQUIRED_ACTIONS)
    else:
        shutil.copytree(support, root)
    metadata(app / "PlugIns/LaunchAppExtension.appex/Metadata.appintents",
             {"LaunchAppExtension"})
    main_plist = app / "Info.plist"
    new_info = plistlib.loads(main_plist.read_bytes())
    require(new_info.get("CFBundleIdentifier") == "com.kdt.livecontainer",
            "Unexpected archive bundle identity")
    copied = []
    with zipfile.ZipFile(release) as upstream:
        require(len(upstream.namelist()) == len(set(upstream.namelist())),
                "Duplicate release archive member")
        old_info = plistlib.loads(upstream.read(BASE + "Info.plist"))
        require(old_info.get("CFBundleIdentifier") == new_info.get("CFBundleIdentifier"),
                "Upstream compatibility identity mismatch")
        for key, expected in LEGACY_PLIST_KEYS.items():
            require(old_info.get(key) == expected, f"Unexpected official legacy value: {key}")
            current = new_info.setdefault(key, [])
            require(isinstance(current, list) and all(isinstance(v, str) for v in current),
                    f"Malformed source-built legacy value: {key}")
            current.extend(v for v in expected if v not in current)
        for rel, expected_sha in FALLBACK_FILES.items():
            source = upstream.read(BASE + rel)
            require(hashlib.sha256(source).hexdigest() == expected_sha,
                    f"Official compatibility entry changed: {rel}")
            path = app / rel
            if path.exists():
                require(path.is_file() and not path.is_symlink(), f"Unsafe existing compatibility file: {rel}")
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(source)
            if rel.endswith(".dylib") or rel.endswith("/InstallerCompatibility"):
                path.chmod(0o755)
            copied.append(rel)
    for rel, intent_name in (("Intents.intentdefinition", "RefreshAll"),
                             ("ViewApp.intentdefinition", "ViewApp")):
        definitions = plistlib.loads((app / rel).read_bytes())
        require(intent_name in {entry.get("INIntentName") for entry in definitions["INIntents"]},
                f"Invalid compatibility intent definition: {rel}")
    marker = app / "Frameworks/InstallerCompatibility.framework"
    marker_info = plistlib.loads((marker / "Info.plist").read_bytes())
    require(marker_info.get("CFBundleIdentifier") == "com.SideStore.SideStore" and
            marker_info.get("CFBundleExecutable") == "InstallerCompatibility" and
            (marker / "InstallerCompatibility").stat().st_size > 0,
            "Invalid installer compatibility marker")
    require(not any(k.startswith("ALT") for k in marker_info), "Unexpected installer certificate metadata")
    require((app / "Frameworks/StrataFrameGen.dylib").stat().st_size > 0,
            "Missing frame-generation compatibility binary")
    require((app / "Frameworks/CydiaSubstrate.framework/CydiaSubstrate").stat().st_size > 0,
            "Missing CydiaSubstrate framework in full source archive")
    main_plist.write_bytes(plistlib.dumps(new_info, fmt=plistlib.FMT_BINARY))
    check_no_credentials(app)
    print("Built AppIntents metadata validated; imported pinned compatibility files:", copied)


if __name__ == "__main__":
    require(len(sys.argv) == 3, "usage: package-refresh-test.py APP_DIR OFFICIAL_IPA")
    package(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]))
