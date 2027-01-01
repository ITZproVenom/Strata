// Checks how Strata asks for and checks Apple's verification code, against made-up answers. Never contacts Apple.
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
func fixture(_ locale: String = "en_US") -> AnisetteData {
    AnisetteData(machineID: "m", oneTimePassword: "o", localUserID: "l", routingInfo: 1,
                 deviceUniqueIdentifier: "d", deviceSerialNumber: "s", deviceDescription: "c",
                 date: Date(), locale: Locale(identifier: locale), timeZone: .current)
}
final class AppleAPI { static let shared = AppleAPI(); let session: URLSession = { let c = URLSessionConfiguration.ephemeral; c.protocolClasses = [Fake.self]; return URLSession(configuration: c) }() }
final class Fake: URLProtocol {
    nonisolated(unsafe) static var answers: [String: [(Int, String)]] = [:]; nonisolated(unsafe) static var calls: [String] = []
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        var body = request.httpBody ?? Data()
        if body.isEmpty, let s = request.httpBodyStream { s.open(); var b = [UInt8](repeating: 0, count: 4096); while case let n = s.read(&b, maxLength: 4096), n > 0 { body.append(contentsOf: b[0..<n]) } }
        let json = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
        let key = request.httpMethod! + " " + request.url!.path
        Fake.calls.append(key + ((json?["phoneNumber"] as? [String: Any])?["id"].map { " #\($0)" } ?? ""))
        var list = Fake.answers[key] ?? [(500, "")]; let answer = list.removeFirst(); if !list.isEmpty { Fake.answers[key] = list }
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: answer.0, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(answer.1.utf8)); client?.urlProtocolDidFinishLoading(self)
    }
}
let numbers = #"{"trustedPhoneNumbers":[{"id":3,"lastTwoDigits":"42","numberWithDialCode":"x","pushMode":"sms"}]}"#
let good = #"<plist version="1.0"><dict><key>ec</key><integer>0</integer></dict></plist>"#
let wrong = #"<plist version="1.0"><dict><key>ec</key><integer>-21669</integer><key>em</key><string>no</string></dict></plist>"#
let info = "GET /auth", push = "GET /auth/verify/trusteddevice", text = "PUT /auth/verify/phone", check = "POST /auth/verify/phone/securitycode", device = "GET /grandslam/GsService2/validate"
nonisolated(unsafe) var failed = 0
func checkResult(_ name: String, _ pass: Bool) {
    if !pass { failed += 1 }
    print(pass ? "PASS" : "FAIL", name)
}

// Foundation can omit an implied script on Darwin. Compare with the same locale without overrides.
let chineseBase = Locale(identifier: "zh_Hans_CN").identifier
for (raw, clean) in [("en_US@rg=inzzzz", "en_US"), ("en-US-u-rg-inzzzz", "en_US"),
                     ("zh_Hans_CN@calendar=chinese", chineseBase), ("es_419", "es_419"),
                     ("fr_CA", "fr_CA"), ("", "en_US")] {
    let request = Authentication.makeTwoFactorCodeRequest(
        url: URL(string: "https://gsa.apple.com/auth")!, dsid: "1", idmsToken: "t", anisetteData: fixture(raw))
    let client = Authentication.signInClientData(fixture(raw))
    let sent = request.value(forHTTPHeaderField: "X-Apple-Locale")
    if sent != clean { print("Expected \(clean), sent \(sent ?? "nil")") }
    checkResult("Apple locale " + raw, sent == clean
                && client["loc"] as? String == clean && client["X-Apple-Locale"] as? String == clean)
}

let remoteData = Data(#"{"X-Apple-I-MD-M":"m","X-Apple-I-MD":"o","X-Apple-I-MD-RINFO":"1"}"#.utf8)
let before = Date()
let remote = try await FixtureManager().extractAnisetteData(remoteData, nil, v3: true)
let remoteRequest = Authentication.makeTwoFactorCodeRequest(
    url: URL(string: "https://gsa.apple.com/auth")!, dsid: "1", idmsToken: "t", anisetteData: remote)
let wireDate = remoteRequest.value(forHTTPHeaderField: "X-Apple-I-Client-Time").flatMap(ISO8601DateFormatter().date)
checkResult("remote time round-trips in \(TimeZone.current.identifier)",
            wireDate.map { $0 >= before.addingTimeInterval(-1) && $0 <= Date() } == true)

func run(_ name: String, _ answers: [String: [(Int, String)]], alreadySent: Bool = false, textFirst: Bool = false, askText: Bool = false, choice: Int? = nil, cancel: Bool = false, expect: [String], accepted: Bool = true, says: String) async {
    Fake.answers = answers; Fake.calls = []; var said = "", ok = true
    do {
        try await Authentication.requestTrustedDeviceTwoFactorCode(dsid: "1", idmsToken: "t", alreadySent: alreadySent, textFirst: textFirst, anisetteData: fixture()) { done in
            if askText { _ = await Authentication.sendCodeBySMS(to: choice) }
            said = Authentication.lastCodeDelivery; done(cancel ? nil : "123456")
        }
    } catch { ok = false }
    let pass = Fake.calls == expect && ok == accepted && said.contains(says); if !pass { failed += 1 }
    print(pass ? "PASS" : "FAIL", name, pass ? "" : "\(Fake.calls) ok=\(ok) \(said)")
}
await run("device code", [info: [(200, numbers)], push: [(200, "")], device: [(200, good)]], expect: [push, device], says: "asked to show")
await run("already sent is asked for too", [info: [(200, numbers)], push: [(200, "")], device: [(200, good)]], alreadySent: true, expect: [push, device], says: "asked to show")
await run("refused by devices, texts by itself", [info: [(200, numbers)], push: [(403, "")], text: [(200, "")], check: [(200, "")]], alreadySent: true, expect: [push, info, text + " #3", check + " #3"], says: "ending in 42")
await run("everything refused still takes a code", [info: [(403, "")], push: [(403, "")], text: [(403, "")], device: [(200, good)]], alreadySent: true, expect: [push, info, device], says: "Enter the code Apple shows")
await run("stale number is corrected once", [info: [(200, #"{"trustedPhoneNumbers":[{"id":1}]}"#)], push: [(200, "")], text: [(412, numbers), (200, "")], check: [(200, "")]], askText: true, expect: [push, info, text + " #1", text + " #3", check + " #3"], says: "ending in 42")
await run("text already active", [info: [(200, numbers)], push: [(200, "")], text: [(412, numbers)], check: [(200, "")]], askText: true, expect: [push, info, text + " #3", check + " #3"], says: "last text message")
await run("too many texts, last code works", [info: [(200, numbers)], push: [(200, "")], text: [(423, #"{"serviceErrors":[{"code":"-22981","message":"Try later"}]}"#)], check: [(200, "")]], askText: true, expect: [push, info, text + " #3", check + " #3"], says: "Try later")
await run("device code after asking for a text", [info: [(200, numbers)], push: [(200, "")], text: [(200, "")], check: [(400, #"{"serviceErrors":[{"code":"-21669"}]}"#)], device: [(200, good)]], askText: true, expect: [push, info, text + " #3", check + " #3", device], says: "ending in 42")
await run("account that only gets texts", [info: [(200, numbers)], text: [(200, "")], check: [(200, "")]], textFirst: true, expect: [info, text + " #3", check + " #3"], says: "ending in 42")
await run("wrong code", [info: [(200, numbers)], push: [(200, "")], device: [(200, wrong)]], expect: [push, device], accepted: false, says: "asked to show")
await run("500 on lookup and device does not send to a made-up ID",
          [info: [(500, "")], push: [(500, "")], text: [(500, "")], device: [(200, good)]],
          expect: [push, info, device], says: "HTTP 500")
await run("phone lookup retry finds the real number",
          [info: [(500, ""), (200, numbers)], push: [(500, "")], text: [(200, "")], check: [(200, "")]],
          askText: true, expect: [push, info, info, text + " #3", check + " #3"], says: "ending in 42")
await run("SMS-only lookup error is preserved",
          [info: [(500, #"{"serviceErrors":[{"code":"-28248","message":"Try later"}]}"#)], device: [(200, good)]],
          textFirst: true, expect: [info, device], says: "-28248")
let multiple = #"{"trustedPhoneNumbers":[{"id":3,"lastTwoDigits":"42"},{"id":9,"lastTwoDigits":"23"}]}"#
await run("multiple numbers await a choice",
          [push: [(500, "")], info: [(200, multiple)]],
          cancel: true, expect: [push, info], accepted: false, says: "Choose which")
await run("only send to the chosen number",
          [push: [(500, "")], info: [(200, multiple)], text: [(200, "")], check: [(200, "")]],
          askText: true, choice: 9, expect: [push, info, text + " #9", check + " #9"], says: "ending in 23")
await run("don't reuse an unrecognized selection",
          [push: [(500, "")], info: [(200, multiple)]],
          askText: true, choice: 5, cancel: true, expect: [push, info], accepted: false, says: "Choose which")
await run("cancel after the reported 500 errors never submits a code",
          [push: [(500, "")], info: [(500, "")], text: [(500, "")]],
          cancel: true, expect: [push, info], accepted: false, says: "Couldn't load trusted numbers")
await run("a server error cannot validate a code",
          [push: [(200, "")], device: [(500, good)]],
          expect: [push, device], accepted: false, says: "asked to show")
await run("SMS error inside a success response",
          [info: [(200, numbers)], text: [(200, #"{"serviceErrors":[{"code":-28248,"message":"Try later"}]}"#)]],
          textFirst: true, cancel: true, expect: [info, text + " #3"], accepted: false, says: "Try later")
nonisolated(unsafe) var trace = [String]()
Authentication.codeTrace = { trace.append($0) }
await run("numeric Apple error is visible without logging the message",
          [push: [(500, #"{"serviceErrors":[{"code":-28248,"message":"private"}]}"#)], info: [(500, "")]],
          cancel: true, expect: [push, info], accepted: false, says: "-28248")
Authentication.codeTrace = nil
checkResult("only status codes in the trace", trace.contains("devices: HTTP 500, Apple -28248")
            && !trace.joined().contains("private") && !trace.joined().contains("0 found"))
checkResult("resend closes on cancel", await Authentication.resendTrustedDeviceCode() == "No sign-in is waiting for a code.")
print(failed == 0 ? "ALL PASS" : "\(failed) FAILED"); exit(failed == 0 ? 0 : 1)
