// Offline boundary doubles. No Apple, pairing, profile writes or network.
import Foundation
struct StrataAddonError: LocalizedError {
  let text: String
  init(_ msg: String) { self.text = msg }
  var errorDescription: String? { text }
}
let phone = "000081100000111122223333", teamID = "TEAM2B3X5Z"
let leaf = Data([1,2,3])
struct Team { let identifier: String }
struct StrataInstallSigning { static let current = Self(); let teamID: String? = "TEAM2B3X5Z" }
@MainActor final class StrataAppleAccount {
   struct Tunnel {
     let pairing = "", address = ""; let port: UInt16 = 1
     static func configured() throws -> Self { Self() }
   }
   struct RenewalPlan { let team = Team(identifier: teamID); var registered = [[String: Any]](); let session = "" }
   var requested = [String](), next = [String:Data]()
   var beforeLookup: (() -> Void)?
   func appProfile(identifier: String, name: String, extraMemory: Bool, baseline: Date? = nil, beforeMutation: () throws -> Void = {},
                   listed: [[String:Any]], session: String, team: Team) async throws -> StrataProfile {
       requested.append(identifier); beforeLookup?()
       try beforeMutation()
       guard let bytes = next[identifier], let p = StrataProfile(data: bytes) else { throw StrataAddonError("mock Apple unavailable") }
       return p
   }

}
@MainActor final class StrataHomeScreenApps {
   static let shared = StrataHomeScreenApps()
   var apps = [StrataHomeScreenApp]()
   func note(_ p: String, for app: StrataHomeScreenApp) { if let i=apps.firstIndex(where: {$0.id == app.id}) { apps[i].problem = p } }
   func updateIfTracked(_ app: StrataHomeScreenApp)->Bool { guard let i=apps.firstIndex(where: {$0.id==app.id && $0.certificate==app.certificate}) else {return false}; apps[i]=app; return true }
}
@MainActor enum StrataLegacyRefreshDiscovery {
   static func verified(inventory: [String:Any], team: String, only ids: Set<String>?) throws -> (apps: [StrataHomeScreenApp], skipped: [String]) {
       return (live.filter { ids?.contains($0.id) == true },[])
   }
   static var live = [StrataHomeScreenApp]()
   static var scanned = [Set<String>]()
   static var fail = false
   static func scan(team: String, tunnel: StrataAppleAccount.Tunnel, only ids: Set<String>) async throws ->
     (apps: [StrataHomeScreenApp], skipped: [String]) {
       scanned.append(ids); if fail { throw StrataAddonError("no tunnel") }
       return (live.filter{ids.contains($0.id)},[])
   }
}
enum StrataSelfRefresh {
    static var scopes: [Set<String>] = []
    static var scoped: [String:[String:Any]] = [:]
    static var raw: [String:Any] = [:]
    static func legacyRefreshInventory(team: String, only: Set<String>, pairingFile: String, address: String, port: UInt16) throws -> [String:Any] {
        scopes.append(only); if only.count == 1, let id = only.first, let result = scoped[id] { return result }; return raw
    }
    static var installs = [String]()
    static var refusal = Set<String>()
    static func deviceIdentifier(pairingFile: String, address: String, port: UInt16) throws -> String {phone}
    static func installProfiles(_ data: [Data], uuids: [String], pairingFile: String, address: String, port: UInt16,
               progress: (Double, String)->Void) throws {
       precondition(data.count == 1 && uuids.count == 1 && StrataProfile(data:data[0])?.uuid == uuids[0])
       installs.append(uuids[0]); if refusal.contains(uuids[0]) { throw StrataAddonError("readback failed") }
    }
}

@MainActor enum StrataRefreshLog {
    static var events = [String]()
    static func add(_ event: String) { events.append(event) }
}
