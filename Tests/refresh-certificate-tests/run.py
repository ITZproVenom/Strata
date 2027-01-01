"""Use the shipped revoke/readCertificateList routines; emulate Apple replies, never a real account."""
from pathlib import Path
import tempfile, subprocess
d=Path(__file__).resolve().parent;r=d.parents[1];s=(r/'LiveContainerSwiftUI/Views/StrataAppleAccount.swift').read_text()
read=s[s.index('    private func readCertificateList'):s.index('    private func reloadWithinOperation')]
revoke=s[s.index('    func revoke(_ row:'):s.index('    // MARK: Refresh Strata itself')]
with tempfile.TemporaryDirectory() as t:
    t=Path(t);src=t/'Methods.swift';src.write_text('import Foundation\nextension StrataAppleAccount {\n'+read+revoke+'}\n')
    exe=t/'tests';subprocess.run(['swiftc','-swift-version','5','-parse-as-library',src,d/'Cases.swift','-o',exe],check=True)
    subprocess.run([exe],check=True)
