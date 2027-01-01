"""Exercise the actual host verification and recovery path with synthetic iPhone service boundaries."""
from pathlib import Path
import subprocess,tempfile
t=Path(__file__).resolve().parent
r=t.parents[1]
src=(r/'LiveContainerSwiftUI/Views/StrataPreparedRefresh.swift').read_text()
def section(a,b):
    i=src.index(a);return src[i:src.index(b,i)]
wrapped='import Foundation\n'+section('enum StrataDeviceRefreshDiagnostic','/// Mobile data is the only')+'\nextension StrataAppleAccount {\n'+section('    private func hostInventory','    /// Gives the prepared profiles').replace('    private func verifyHost','    func verifyHost')+'\n}\n'
with tempfile.TemporaryDirectory() as d:
    f=Path(d)/'Host.swift'; f.write_text(wrapped)
    exe=Path(d)/'host'
    subprocess.run(['swiftc','-swift-version','5',f,r/'LiveContainerSwiftUI/Models/StrataProfileRenewalPolicy.swift',t/'Cases.swift','-o',exe],check=True)
    subprocess.run([exe],check=True)
