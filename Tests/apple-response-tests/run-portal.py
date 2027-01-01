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
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d); extracted=p/'Extracted.swift'; binary=p/'test'; extracted.write_text(flow)
    subprocess.run([os.environ.get('SWIFTC','swiftc'),'-swift-version','5','-parse-as-library',extracted,api/'AppleResponse.swift',api/'AppleAPIError.swift',models/'Account.swift',models/'Team.swift',tests/'PortalMocks.swift',tests/'PortalCases.swift','-o',binary], check=True)
    subprocess.run([binary], check=True)
