"""Source checks; not an iPhone interaction test."""
from pathlib import Path
root=Path(__file__).resolve().parents[2]
ui=(root/"LiveContainerSwiftUI/Strata3/StrataCertificateExport.swift").read_text()
vault=(root/"LiveContainer/LCSharedUtils.m").read_text().split("+ (NSDictionary *)strataIdentityForUserExport {",1)[1].split("\n}",1)[0]
for token in ["status != errSecItemNotFound","LCCertificateData","LCCertificatePassword"]:
    assert token in vault
assert "pass.txt" not in (root/"LiveContainerSwiftUI/Views/Settings/LCSettingsView.swift").read_text()
for file in ["Strata3/StrataIdentitySettings.swift","Views/StrataAppleAccount.swift","Views/Settings/LCSettingsView.swift"]:
    assert "StrataCertificateExportLink()" in (root/"LiveContainerSwiftUI"/file).read_text()
for token in ["SecureField","evaluatePolicy(.deviceOwnerAuthentication","LCUtils.exportActiveIdentity","operation == ticket",
              "confirmation.utf8","FileWrapper(regularFileWithContents: encrypted)",".fileExporter(","defaultFilename:",
              "Export cancelled.","onDisappear","invalidate()"]:
    assert token in ui,token
for forbidden in ["UIPasteboard","URLSession","print(",".write(to:","temporaryDirectory","UserDefaults"]:
    assert forbidden not in ui
assert ui.index("evaluatePolicy(.deviceOwnerAuthentication") < ui.index("LCUtils.exportActiveIdentity") < ui.index("showFiles = true")
print("PASS: offline UI/source wiring, authenticated export, stale completion/cancel guards, no plaintext legacy export")
