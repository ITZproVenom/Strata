"""Exercise the shipped prepare/apply Swift implementation with mocked iOS and Apple boundaries."""
import pathlib, subprocess, tempfile
root=pathlib.Path(__file__).resolve().parents[2]; tests=pathlib.Path(__file__).resolve().parent
views=root/'LiveContainerSwiftUI/Views'; models=root/'LiveContainerSwiftUI/Models'
package=(views/'StrataPackageInstall.swift').read_text(); native=(views/'StrataNativeRefresh.swift').read_text()
prepared=(views/'StrataPreparedRefresh.swift').read_text()
def section(text, start, until):
    a=text.index(start); return text[a:text.index(until,a)]
flow='\n'.join(['import Foundation\nimport CoreFoundation',
    section(package,'struct StrataHomeScreenApp:', '@MainActor final class StrataHomeScreenApps:'),
    section(native,'struct StrataProfile {', '// MARK: - Saved sign-in'),
    'extension StrataAppleAccount {',section(package,'    func renewHomeScreenApps(', '// MARK: - Screens'),
    'extension StrataRefreshLog {',section(prepared,'    @MainActor struct Timings {','    private static let file'),'}'])
# Linux has no Objective-C dynamic dispatch; the Foundation equality semantics remain the same.
if __import__('sys').platform.startswith('linux'):
    flow=flow.replace('(allowed as AnyObject).isEqual(signed)', '(allowed as? NSObject)?.isEqual(signed) == true')
with tempfile.TemporaryDirectory() as temp:
    p=pathlib.Path(temp); f=p/'Flow.swift'; f.write_text(flow)
    subprocess.run(['swiftc','-swift-version','5',f,models/'StrataProfileRenewalPolicy.swift',models/'StrataLegacyRefreshPolicy.swift',
                    tests/'BoundaryMocks.swift',tests/'FlowCases.swift','-o',p/'test'], check=True)
    subprocess.run([p/'test'],check=True)
