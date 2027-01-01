// A disposable, locally generated test identity only. Never import it into a persistent keychain.
import Foundation
import Security
let encrypted = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
let password = CommandLine.arguments[2]
if #available(macOS 15.0, *) {
    var result: CFArray?
    let options = [kSecImportExportPassphrase as String: password,
                   kSecImportToMemoryOnly as String: true] as [String: Any]
    let status = SecPKCS12Import(encrypted as CFData, options as CFDictionary, &result)
    guard status == errSecSuccess,
          let items = result as? [[String: Any]], items.count == 1,
          items[0][kSecImportItemIdentity as String] != nil else {
        fputs("Apple memory-only import failed: OSStatus \(status)\n", stderr); exit(1)
    }
    print("PASS: Apple Security memory-only import returned a signing identity")
} else { exit(1) }
