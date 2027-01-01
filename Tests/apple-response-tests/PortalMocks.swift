import Foundation
#if !canImport(Darwin)
import FoundationNetworking
#endif

struct StrataAddonError: LocalizedError {
    let text: String
    init(_ message: String) { text = message }
    var errorDescription: String? { text }
}
struct AppleAPISession {}
final class AppleAPI {
    static let shared = AppleAPI()
    let qhURL = URL(string: "https://example.invalid/services/mock/")!
    var reply: [String: Any] = [:]
    var failure: Error?
    var requests = 0
    func sendRequestWithURL(requestURL: URL, additionalParameters: [String: String]?, session: AppleAPISession, team: Team?) async throws -> [String: Any] {
        requests += 1
        if let failure { throw failure }
        return reply
    }
}
@MainActor final class StrataAppleAccount {
    var signoutCount = 0
    func signedOutByApple() -> String { signoutCount += 1; return "never-log-this" }
}
@MainActor enum StrataRefreshLog {
    static var events: [String] = []
    static func add(_ event: String) { events.append(event) }
}
