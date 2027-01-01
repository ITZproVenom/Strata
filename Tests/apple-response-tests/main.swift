import Foundation
#if !canImport(Darwin)
import FoundationNetworking
#endif

@main struct Test {
    static func main() async throws {
        var count = 0
        func check(_ value: Bool, _ label: String) { precondition(value, label); count += 1 }
        let url = URL(string: "https://developerservices2.apple.com/services/QH65B2/viewDeveloper.action?secret=never-log-this")!
        func http(_ status: Int, _ mime: String? = "text/x-xml-plist") -> HTTPURLResponse {
            HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: mime.map { ["Content-Type": $0, "X-Secret": "never-log-this"] })!
        }
        func plist(_ value: Any) -> Data { try! PropertyListSerialization.data(fromPropertyList: value, format: .xml, options: 0) }
        func fail(_ body: Data, _ response: URLResponse, _ format: AppleResponseDecoder.Format = .plist,
                  allowsEmpty: Bool = false, _ expected: AppleResponseFailure.Reason,
                  status: Int? = nil, code: Int? = nil) {
            do {
                _ = try AppleResponseDecoder.decode(body, response: response, operation: .account, format: format, allowsEmptySuccess: allowsEmpty)
                preconditionFailure("expected failure: \(expected.rawValue)")
            } catch let error as AppleResponseFailure {
                check(error.reason == expected && error.httpStatus == status && error.resultCode == code, "typed failure expected \(expected.rawValue), actual \(error.diagnosticLabel)")
                check(!(error.localizedDescription.contains("never-log-this") || error.localizedDescription.contains("https://") || error.description.contains("X-Secret")), "redacted failure")
            } catch { preconditionFailure("unexpected error type") }
        }
        let valid = try AppleResponseDecoder.decode(plist(["resultCode":0,"developer":["id":"never-log-this"]]), response: http(200), operation: .account, format: .plist)
        check(AppleResponseDecoder.resultCode(in: valid) == 0, "valid plist success")
        let denied = try AppleResponseDecoder.decode(plist(["resultCode":1100]), response: http(200), operation: .teams, format: .plist)
        check(AppleResponseDecoder.resultCode(in: denied) == 1100, "explicit Apple denial preserved for portal")
        let json = try AppleResponseDecoder.decode(Data("{\"data\":{}}".utf8), response: http(200,"application/vnd.api+json"), operation: .capabilities, format: .json)
        check(json["data"] is [String: Any], "valid JSON success")
        fail(plist(["resultCode":1100,"userString":"never-log-this"]),http(401),.plist,.httpStatus,status:401,code:1100)
        fail(plist(["resultCode":0]),http(500),.plist,.httpStatus,status:500,code:0)
        fail(Data("<html>never-log-this</html>".utf8),http(503,"text/html"),.plist,.httpStatus,status:503)
        fail(Data([0xff,0xfe,0x01]),http(200),.plist,.malformed,status:200)
        fail(Data("invalid never-log-this".utf8),http(200,"application/json"),.json,.malformed,status:200)
        fail(plist([1,2,3]),http(200),.plist,.wrongRoot,status:200)
        fail(Data("[\"never-log-this\"]".utf8),http(200,"application/json"),.json,.wrongRoot,status:200)
        fail(Data(), http(204),.plist,.empty,status:204)
        fail(Data(), http(403),.json,allowsEmpty:true,.httpStatus,status:403)
        let empty = try AppleResponseDecoder.decode(Data(), response:http(204), operation:.developerService, format:.json, allowsEmptySuccess:true)
        check(empty.isEmpty, "explicit empty-success protocol allowed")
        fail(Data(), URLResponse(url:url,mimeType:nil,expectedContentLength:0,textEncodingName:nil),.plist,.nonHTTP)
        check(AppleResponseOperation.classify(url) == .account, "safe exact operation label")
        check(AppleResponseOperation.classify(URL(string:"https://developerservices2.apple.com/services/v1/bundleIds/never-log-this")) == .capabilities, "safe capability label")
        check(AppleResponseOperation.classify(URL(string:"https://developerservices2.apple.com/never-log-this")) == .developerService, "unknown path not echoed")
        check(AppleResponseDecoder.resultCode(in:["resultCode":"8220"]) == 8220 && AppleResponseDecoder.resultCode(in:["resultCode":true]) == nil && AppleResponseDecoder.resultCode(in:["resultCode":0.5]) == nil, "strict result code parsing")
        for (lexical, expected): (String, Int?) in [("<integer>0</integer>",0),("<string>0</string>",0),("<integer>-29003</integer>",-29003),("<string>-29003</string>",-29003),("<real>0.0</real>",nil),("<real>1100.0</real>",nil),("<real>1.2</real>",nil),("<true/>",nil),("<false/>",nil),("<integer>9223372036854775808</integer>",nil),("<string>9223372036854775808</string>",nil),("<string>00</string>",nil),("<string>+0</string>",nil),("<string> 0</string>",nil)] {
            let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>resultCode</key>\(lexical)</dict></plist>"
            let raw = try AppleResponseDecoder.decode(Data(xml.utf8),response:http(200),operation:.account,format:.plist)
            check(AppleResponseDecoder.resultCode(in:raw) == expected,"exact canonical protocol code")
        }
        // Decode real XML plist values BEFORE JSON bridging, as fetchAccount does.
        func envelope(_ person: String) throws -> [String: Any] {
            let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>developer</key><dict><key>email</key><string>fixture@example.invalid</string><key>personId</key>\(person)</dict></dict></plist>"
            return try AppleResponseDecoder.decode(Data(xml.utf8), response:http(200), operation:.account, format:.plist)
        }
        for (lexical, exact) in [("<integer>123</integer>",123), ("<string>123</string>",123),
                               ("<string>0</string>",0), ("<integer>\(Int.max)</integer>",Int.max),
                               ("<string>\(Int.max)</string>",Int.max)] {
            let normalized = try AppleResponseDecoder.developerDictionary(in: envelope(lexical))
            let account = try JSONDecoder().decode(Account.self, from: JSONSerialization.data(withJSONObject:normalized))
            check(account.identifier == exact && account.appleID == "fixture@example.invalid", "exact normalized account field; no rounding")
        }
        for lexical in ["<string>00123</string>","<string> 123</string>","<string>+123</string>","<string>-123</string>",
                        "<string>1e3</string>","<string>١٢٣</string>","<string></string>","<string>9223372036854775808</string>",
                        "<integer>9223372036854775808</integer>","<integer>-1</integer>","<real>123.0</real>","<real>12.3</real>","<true/>","<false/>"] {
            do {
                _ = try AppleResponseDecoder.developerDictionary(in: envelope(lexical))
                preconditionFailure("invalid personId accepted")
            } catch let error as AppleResponseFailure {
                check(error.operation == .account && error.reason == .invalidFields,"invalid or non-exact ID rejected")
            }
        }
        let accountData = ["email":"fixture@example.invalid","personId":"123"]
        for contradictory: [String: Any] in [["resultCode":1100,"developer":accountData],
                                               ["resultCode":"8220","developer":accountData],
                                               ["resultCode":true,"developer":accountData],
                                               ["error":"never-log-this","developer":accountData],
                                               ["error":"never-log-this"]] {
            do { _ = try AppleResponseDecoder.developerDictionary(in: contradictory); preconditionFailure("denial accepted") }
            catch let error as AppleResponseFailure { check(!error.localizedDescription.contains("never-log-this") && error.operation == .account,"account denial is typed, redacted and blocked") }
        }
        for contradictory: [String:Any] in [["resultCode":1100,"data":[:]],
                                             ["resultCode":"broken","data":[:]],
                                             ["errors":[["detail":"never-log-this"]],"data":[:]],
                                             ["error":"never-log-this","data":[:]], ["error":"never-log-this"]] {
            do { try AppleResponseDecoder.validateNoDenial(in: contradictory, operation:.capabilities); preconditionFailure("capability denial accepted") }
            catch let error as AppleResponseFailure { check(!error.localizedDescription.contains("never-log-this") && error.operation == .capabilities,"capability denial is typed, redacted and blocked") }
        }
        try AppleResponseDecoder.validateNoDenial(in:["data":[:],"errors":[]],operation:.capabilities)
        try AppleResponseDecoder.validateNoDenial(in:["resultCode":0,"data":[:]],operation:.capabilities)
        check(true,"valid direct resources are accepted")
        // Required account metadata remains required; normalizing the ID cannot fabricate an account.
        let missingEmail = try AppleResponseDecoder.developerDictionary(in:["developer":["personId":"123"]])
        check((try? JSONDecoder().decode(Account.self, from:JSONSerialization.data(withJSONObject:missingEmail))) == nil,"missing account email remains invalid")
        let row:[String:Any] = ["identifier":"fixture.example", "appIdId":"opaqueA"]
        let second:[String:Any] = ["identifier":"fixture.*", "appIdId":"opaqueB", "name":123]
        let list = try AppleResponseDecoder.appIDInventory(in:["resultCode":0,"appIds":[row,second]])
        check(list.count == 2,"valid rows incl wildcard and irrelevant optional fields")
        let emptyList = try AppleResponseDecoder.appIDInventory(in:["resultCode":0,"appIds":[]])
        check(emptyList.isEmpty,"explicit empty inventory is meaningful")
        let existing = try AppleResponseDecoder.exactAppID(in:list,matching:"fixture.example")
        check(existing?["appIdId"] as? String == "opaqueA","exact existing ID")
        let absent = try AppleResponseDecoder.exactAppID(in:list,matching:"fixture.other")
        check(absent == nil,"explicitly absent exact ID in valid list")
        for malformed:[String:Any] in [["resultCode":0],["resultCode":0,"appIds":"never-log-this"],
                                         ["resultCode":0,"appIds":[row,["identifier":"never-log-this"]]],
                                         ["resultCode":0,"appIds":[row,["appIdId":"opaqueC"]]],
                                         ["resultCode":0,"appIds":[row,["identifier":"","appIdId":"opaqueC"]]],
                                         ["resultCode":0,"appIds":[row,["identifier":"fixture.second","appIdId":" "]]],
                                         ["resultCode":0,"appIds":[row,row]],
                                         ["resultCode":0,"appIds":[row,["identifier":"FIXTURE.EXAMPLE","appIdId":"opaqueC"]]],
                                         ["resultCode":0,"appIds":[row,["identifier":"fixture.other","appIdId":"OPAQUEA"]]],
                                         ["resultCode":8220,"appIds":[row]], ["resultCode":0,"appIds":[row],"error":"never-log-this"]] {
            do { _ = try AppleResponseDecoder.appIDInventory(in:malformed); preconditionFailure("invalid inventory accepted") }
            catch let e as AppleResponseFailure { check(e.operation == .appIDs && !e.localizedDescription.contains("never-log-this"),"missing/malformed/ambiguous inventory rejected") }
        }
        do { _ = try AppleResponseDecoder.exactAppID(in:list,matching:"FIXTURE.EXAMPLE"); preconditionFailure("case alias treated as absent") }
        catch let e as AppleResponseFailure { check(e.operation == .appIDs,"case alias denied, not missing") }
        let added = try AppleResponseDecoder.returnedAppID(in:["resultCode":0,"appId":["identifier":"fixture.other","appIdId":"opaqueC"]],matching:"fixture.other",existing:list)
        check(added["appIdId"] as? String == "opaqueC","exact newly returned App ID")
        for reply:[String:Any] in [["resultCode":0,"appId":["identifier":"fixture.wrong","appIdId":"opaqueC"]],
                                    ["resultCode":0,"appId":["identifier":"fixture.other","appIdId":"opaqueA"]],
                                    ["resultCode":0,"appId":["identifier":"fixture.other"]], ["resultCode":0]] {
            do { _ = try AppleResponseDecoder.returnedAppID(in:reply,matching:"fixture.other",existing:list); preconditionFailure("mismatched registration accepted") }
            catch let e as AppleResponseFailure { check(e.operation == .appIDRegistration,"mismatched registration response rejected") }
        }
        let task = Task { () -> Bool in
            try? await Task.sleep(nanoseconds:10_000_000_000)
            do { _ = try AppleResponseDecoder.decode(plist(["resultCode":0]), response:http(200), operation:.account,format:.plist); return false }
            catch is CancellationError { return true }
            catch { return false }
        }
        task.cancel()
        check(await task.value,"cancellation remains cancellation")
        print("\(count) Apple response checks passed")
    }
}
