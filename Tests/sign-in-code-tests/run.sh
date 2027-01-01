#!/bin/bash
# Compile the release request code with an in-memory URL protocol and no Apple connection.
set -euo pipefail
cd "$(dirname "$0")"
sources=../../Vendor/StosSign/Sources
auth="$sources/StosSign_Auth/Authentication.swift"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
{
    cat <<'SWIFT'
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
final class Authentication {
    static let dateFormatter = ISO8601DateFormatter()
SWIFT
    awk '/static func signInClientData/{p=1} /Private funcs/{p=0} p' "$auth"
    awk '/MARK: Strata: asking for the code/{p=1} p' "$auth"
    # Exercise the real v3 date conversion, with no provisioning or network.
    cat <<'SWIFT'
final class FixtureManager {
    var localAdiPb: String?
    let clientInfo: String? = "fixture", mdLu: String? = "fixture", deviceId: String? = "fixture"
    func provision() async throws -> AnisetteData { throw AnisetteError.invalidAnisetteData }
SWIFT
    awk '/private func extractAnisetteData/{p=1; sub("private func", "func")} /^extension Data/{p=0} /^enum AnisetteError/{p=1} p' \
        "$sources/StosSign_Anisette/AnisetteManager.swift"
} > "$out/Code.swift"
swiftc -swift-version 5 -o "$out/test" "$out/Code.swift" \
    "$sources/StosSign_Common/Models/Anisette/AnisetteData.swift" \
    "$sources/StosSign_API/AppleAPIError.swift" main.swift
for zone in UTC Asia/Kolkata America/Los_Angeles; do
    echo "Testing with TZ=$zone"
    TZ="$zone" "$out/test"
done
