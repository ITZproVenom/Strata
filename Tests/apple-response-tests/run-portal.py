"""Compile the actual production portal and teams wrappers with synthetic API-only boundaries."""
import os, pathlib, subprocess, tempfile
root=pathlib.Path(__file__).resolve().parents[2]; tests=pathlib.Path(__file__).resolve().parent
vendor=root/'Vendor/StosSign/Sources'; api=vendor/'StosSign_API'; models=vendor/'StosSign_Common/Models/Apple API'
native=(root/'LiveContainerSwiftUI/Views/StrataNativeRefresh.swift').read_text()
source=(api/'AppleAPI.swift').read_text()
def section(code,start,end):
    a=code.index(start); return code[a:code.index(end,a)]
flow='\n'.join(['import Foundation','extension StrataAppleAccount {',section(native,'    func portal(','    // MARK: App IDs'),'}',
    'extension AppleAPI {',section(source,'    public func fetchTeamsForAccount(','    public func fetchDevicesForTeam('),'}'])
# The actual refresh, install, and prepared-recovery entrypoints must all use the same
# checked inventory wrapper before any registration. There should be only one direct lookup.
package=(root/'LiveContainerSwiftUI/Views/StrataPackageInstall.swift').read_text()
prepared=(root/'LiveContainerSwiftUI/Views/StrataPreparedRefresh.swift').read_text()
for code in (native,package,prepared):
    assert 'try await registeredAppIDs(session: session, team: team)' in code
assert sum(code.count('portal("ios/listAppIds"') for code in (native,package,prepared)) == 1
assert 'AppleResponseDecoder.exactAppID(in: registered' in native
assert 'AppleResponseDecoder.exactAppID(in: listed' in package
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d); extracted=p/'Extracted.swift'; binary=p/'test'; extracted.write_text(flow)
    subprocess.run([os.environ.get('SWIFTC','swiftc'),'-swift-version','5','-parse-as-library',extracted,api/'AppleResponse.swift',api/'AppleAPIError.swift',models/'Account.swift',models/'Team.swift',tests/'PortalMocks.swift',tests/'PortalCases.swift','-o',binary], check=True)
    subprocess.run([binary], check=True)
