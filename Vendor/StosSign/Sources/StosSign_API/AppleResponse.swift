import Foundation
import CoreFoundation
#if !canImport(Darwin)
import FoundationNetworking
#endif

/// Static, non-identifying labels: never expose a request URL, App ID, team, or headers.
public enum AppleResponseOperation: String, Sendable {
    case account = "developer account"
    case teams = "development teams"
    case certificates = "development certificates"
    case devices = "device list"
    case deviceRegistration = "device registration"
    case appIDs = "app IDs"
    case appIDRegistration = "app ID registration"
    case capabilities = "app permissions"
    case appGroups = "application groups"
    case profile = "provisioning profile"
    case profileDeletion = "profile renewal"
    case developerService = "developer service"

    public static func classify(_ url: URL?) -> Self {
        guard let url else { return .developerService }
        switch url.lastPathComponent {
        case "viewDeveloper.action": return .account
        case "listTeams.action": return .teams
        case "listAllDevelopmentCerts.action", "submitDevelopmentCSR.action", "revokeDevelopmentCert.action": return .certificates
        case "listDevices.action": return .devices
        case "addDevice.action": return .deviceRegistration
        case "listAppIds.action": return .appIDs
        case "addAppId.action", "deleteAppId.action": return .appIDRegistration
        case "updateAppId.action": return .capabilities
        case "listApplicationGroups.action", "addApplicationGroup.action", "assignApplicationGroupToAppId.action": return .appGroups
        case "downloadTeamProvisioningProfile.action": return .profile
        case "deleteProvisioningProfile.action": return .profileDeletion
        default:
            if url.pathComponents.contains("bundleIds") || url.pathComponents.contains("capabilities") { return .capabilities }
            return .developerService
        }
    }
}

/// A response failure carries ONLY fixed labels and numeric status/code. Never store the response body,
/// request data, identities, URL, headers, error message supplied by the server, or an underlying error.
public struct AppleResponseFailure: LocalizedError, CustomStringConvertible, Sendable {
    public enum Reason: String, Sendable {
        case nonHTTP = "non-HTTP response"
        case httpStatus = "HTTP request failed"
        case empty = "empty reply"
        case malformed = "unreadable reply format"
        case wrongRoot = "unexpected reply structure"
        case missingFields = "missing expected fields"
        case invalidFields = "invalid expected fields"
        case denied = "Apple rejected the request"
    }
    public enum Content: String, Sendable {
        case plist = "plist/XML"
        case json = "JSON"
        case html = "HTML"
        case other = "other format"
        case missing = "unknown format"
    }
    public let operation: AppleResponseOperation
    public let reason: Reason
    public let httpStatus: Int?
    public let content: Content?
    public let resultCode: Int?

    public init(operation: AppleResponseOperation, reason: Reason, httpStatus: Int? = nil,
                content: Content? = nil, resultCode: Int? = nil) {
        self.operation = operation; self.reason = reason; self.httpStatus = httpStatus
        self.content = content; self.resultCode = resultCode
    }

    public var diagnosticLabel: String {
        var parts = ["Apple: \(operation.rawValue): \(reason.rawValue)"]
        if let httpStatus { parts.append("HTTP \(httpStatus)") }
        if let content { parts.append(content.rawValue) }
        if let resultCode { parts.append("Apple code (\(resultCode))") }
        return parts.joined(separator: "; ")
    }
    public var errorDescription: String? { diagnosticLabel + ". No successful response was confirmed." }
    public var description: String { diagnosticLabel }
}

public enum AppleResponseDecoder {
    public enum Format { case plist, json }

    /// Only integer result codes are protocol codes; a boolean or fractional number is not success.
    public static func resultCode(in dictionary: [String: Any]) -> Int? {
        if let string = dictionary["resultCode"] as? String {
            guard let value = Int(string), String(value) == string else { return nil }
            return value
        }
        guard let number = dictionary["resultCode"] as? NSNumber,
              CFGetTypeID(number) != CFBooleanGetTypeID(),
              ["c", "C", "s", "S", "i", "I", "l", "L", "q", "Q"].contains(String(cString: number.objCType)) else { return nil }
        return Int(number.stringValue)
    }

    /// Validate contradictory protocol results before accepting an otherwise valid-looking result.
    /// An omitted resultCode is permitted for endpoints that return a resource directly.
    public static func validateNoDenial(in response: [String: Any], operation: AppleResponseOperation) throws {
        try Task.checkCancellation()
        if response["resultCode"] != nil {
            guard let code = resultCode(in: response) else {
                throw AppleResponseFailure(operation: operation, reason: .invalidFields)
            }
            guard code == 0 else {
                throw AppleResponseFailure(operation: operation, reason: .denied, resultCode: code)
            }
        }
        // Error text/objects are never included in the typed failure or diagnostic logs.
        func nonemptyError(_ value: Any?) -> Bool {
            guard let value, !(value is NSNull) else { return false }
            if let string = value as? String { return !string.isEmpty }
            if let array = value as? [Any] { return !array.isEmpty }
            if let dictionary = value as? [String: Any] { return !dictionary.isEmpty }
            return true
        }
        if nonemptyError(response["error"]) || nonemptyError(response["errors"]) {
            throw AppleResponseFailure(operation: operation, reason: .denied, resultCode: resultCode(in: response))
        }
    }

    /// A person identifier is an exact unsigned integer, not a measured number. Check the RAW plist
    /// object before JSON bridging can turn a floating point value such as 123.0 into the integer 123.
    /// The only permitted textual representation is a canonical, unsigned ASCII decimal integer.
    public static func canonicalPersonID(_ value: Any?) -> Int? {
        if let text = value as? String {
            guard !text.isEmpty, text.utf8.allSatisfy({ (48...57).contains($0) }),
                  let integer = Int(text), integer >= 0, String(integer) == text else { return nil }
            return integer
        }
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              ["c", "C", "s", "S", "i", "I", "l", "L", "q", "Q"].contains(String(cString: number.objCType)),
              let integer = Int(number.stringValue), integer >= 0 else { return nil }
        return integer
    }

    /// Use Apple's authenticated developer response, never manufacture an account or accept a denial.
    /// Normalize only personId; Account's existing required fields still have to decode normally.
    public static func developerDictionary(in response: [String: Any]) throws -> [String: Any] {
        try validateNoDenial(in: response, operation: .account)
        guard var developer = response["developer"] as? [String: Any] else {
            throw AppleResponseFailure(operation: .account, reason: .missingFields,
                                       resultCode: resultCode(in: response))
        }
        guard let personID = canonicalPersonID(developer["personId"]) else {
            throw AppleResponseFailure(operation: .account, reason: .invalidFields,
                                       resultCode: resultCode(in: response))
        }
        developer["personId"] = personID
        try Task.checkCancellation()
        return developer
    }

    /// Require the complete identifier inventory before interpreting absence as permission to register.
    /// Optional display names and capability fields do not identify a row. Wildcard IDs remain valid
    /// inventory rows, but are not substitutes for an exact requested bundle ID.
    public static func appIDInventory(in response: [String: Any]) throws -> [[String: Any]] {
        try validateNoDenial(in: response, operation: .appIDs)
        guard let rows = response["appIds"] as? [[String: Any]] else {
            throw AppleResponseFailure(operation: .appIDs, reason: .missingFields)
        }
        try validateAppIDRows(rows, operation: .appIDs)
        return rows
    }

    private static func validIdentityField(_ value: Any?) -> String? {
        guard let value = value as? String, !value.isEmpty,
              !value.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) || CharacterSet.controlCharacters.contains($0) }) else { return nil }
        return value
    }

    private static func validateAppIDRows(_ rows: [[String: Any]], operation: AppleResponseOperation) throws {
        var bundles = Set<String>(), portalIDs = Set<String>()
        for row in rows {
            try Task.checkCancellation()
            guard let bundle = validIdentityField(row["identifier"]), let portal = validIdentityField(row["appIdId"]),
                  bundles.insert(bundle.lowercased()).inserted, portalIDs.insert(portal.lowercased()).inserted else {
                throw AppleResponseFailure(operation: operation, reason: .invalidFields)
            }
        }
    }

    /// Missing and ambiguous are distinct. A case alias may not be used as the exact registered ID,
    /// nor treated as evidence that registration of another ID is necessary.
    public static func exactAppID(in rows: [[String: Any]], matching identifier: String) throws -> [String: Any]? {
        try validateAppIDRows(rows, operation: .appIDs)
        guard let row = rows.first(where: { ($0["identifier"] as? String)?.lowercased() == identifier.lowercased() }) else { return nil }
        guard row["identifier"] as? String == identifier else {
            throw AppleResponseFailure(operation: .appIDs, reason: .invalidFields)
        }
        return row
    }

    /// A successful registration response must identify exactly the requested bundle, with an
    /// unused portal ID, before it may enter the already verified inventory.
    public static func returnedAppID(in response: [String: Any], matching identifier: String,
                                     existing rows: [[String: Any]]) throws -> [String: Any] {
        try validateNoDenial(in: response, operation: .appIDRegistration)
        guard let row = response["appId"] as? [String: Any] else {
            throw AppleResponseFailure(operation: .appIDRegistration, reason: .missingFields)
        }
        guard row["identifier"] as? String == identifier else {
            throw AppleResponseFailure(operation: .appIDRegistration, reason: .invalidFields)
        }
        try validateAppIDRows(rows + [row], operation: .appIDRegistration)
        return row
    }

    private static func content(_ response: HTTPURLResponse) -> AppleResponseFailure.Content {
        guard let mime = response.mimeType?.lowercased() else { return .missing }
        if mime == "text/html" || mime == "application/xhtml+xml" { return .html }
        if mime == "application/json" || mime.hasSuffix("+json") { return .json }
        if mime.contains("plist") || mime == "text/xml" || mime == "application/xml" || mime.hasSuffix("+xml") { return .plist }
        return .other
    }

    private static func parse(_ data: Data, format: Format) throws -> Any {
        switch format {
        case .plist: return try PropertyListSerialization.propertyList(from: data, options: [], format: nil)
        case .json: return try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
        }
    }

    /// Accept only an HTTP success with the expected dictionary. Cancellation is never converted into
    /// a response failure. Non-2xx responses cannot be mistaken for success even if their body says so.
    public static func decode(_ data: Data, response: URLResponse, operation: AppleResponseOperation,
                              format: Format, allowsEmptySuccess: Bool = false) throws -> [String: Any] {
        try Task.checkCancellation()
        guard let http = response as? HTTPURLResponse else {
            throw AppleResponseFailure(operation: operation, reason: .nonHTTP)
        }
        let type = content(http)
        func failure(_ reason: AppleResponseFailure.Reason, code: Int? = nil) -> AppleResponseFailure {
            AppleResponseFailure(operation: operation, reason: reason, httpStatus: http.statusCode, content: type, resultCode: code)
        }
        guard (200...299).contains(http.statusCode) else {
            // Preserve an explicit numeric Apple protocol denial when readable. Do not retain or display its body.
            let parsed = data.count <= 512 * 1024 ? (try? parse(data, format: format)) as? [String: Any] : nil
            try Task.checkCancellation()
            throw failure(.httpStatus, code: parsed.flatMap(resultCode(in:)))
        }
        if data.isEmpty {
            if allowsEmptySuccess { return [:] }
            throw failure(.empty)
        }
        let parsed: Any
        do { parsed = try parse(data, format: format) }
        catch { try Task.checkCancellation(); throw failure(.malformed) }
        try Task.checkCancellation()
        guard let dictionary = parsed as? [String: Any] else { throw failure(.wrongRoot) }
        return dictionary
    }
}
