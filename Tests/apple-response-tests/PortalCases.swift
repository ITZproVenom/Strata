import Foundation
#if !canImport(Darwin)
import FoundationNetworking
#endif

@main struct PortalCases {
    @MainActor static func main() async throws {
        let api = AppleAPI.shared, owner = StrataAppleAccount(), session = AppleAPISession()
        let marker = "never-log-this"
        var count = 0
        func check(_ ok: Bool, _ label: String) { precondition(ok, label); count += 1 }
        func safe(_ s: String) -> Bool { !s.contains(marker) && !s.contains("https://") }
        func call() async throws -> [String: Any] {
            try await owner.portal("ios/downloadTeamProvisioningProfile", ["sensitive":marker], session:session, team:nil)
        }
        func denied(reply: [String: Any], failure: Error? = nil, expectedCode: Int? = nil) async {
            api.reply = reply; api.failure = failure
            let previous = api.requests
            do { _ = try await call(); preconditionFailure("denial was accepted") }
            catch let e as StrataAddonError {
                check(safe(e.localizedDescription) && e.text.contains("provisioning profile"), "typed safe context")
                if let expectedCode { check(e.text.contains("(\(expectedCode))"), "numeric recovery code preserved") }
            } catch let e as AppleResponseFailure {
                check(failure is AppleResponseFailure && safe(e.localizedDescription) && e.operation == .profile, "HTTP response remains typed, not eligible for protocol recovery")
                if let expectedCode { check(e.resultCode == expectedCode, "diagnostic code retained without authorizing recovery") }
            } catch { preconditionFailure("unexpected error type") }
            check(api.requests == previous + 1, "exactly one request")
            check(StrataRefreshLog.events.allSatisfy(safe), "safe persisted status")
        }
        for code: Any in [0,"0"] {
            api.reply = ["resultCode":code,"data":["value":123]]
            let previous = api.requests
            let returned = try await call()
            check(returned["data"] is [String:Any] && api.requests == previous + 1,"canonical portal success")
        }
        await denied(reply:["resultCode":0,"error":marker,"data":[:]])
        await denied(reply:["resultCode":"0","errors":[["detail":marker]],"data":[:]])
        await denied(reply:["resultCode":8220,"userString":marker],expectedCode:8220)
        await denied(reply:["resultCode":"35","resultString":marker],expectedCode:35)
        await denied(reply:["resultCode":1100,"userString":marker],expectedCode:1100)
        check(owner.signoutCount == 1,"only confirmed protocol expiry calls existing signout policy")
        await denied(reply:[:],failure:AppleResponseFailure(operation:.profile,reason:.httpStatus,httpStatus:503,resultCode:1100),expectedCode:1100)
        check(owner.signoutCount == 1,"HTTP failure never clears saved sign-in")
        for code in [8220, 35, 7460] {
            await denied(reply:[:],failure:AppleResponseFailure(operation:.profile,reason:.httpStatus,httpStatus:503,resultCode:code),expectedCode:code)
            // Production registration/recovery branches accept ONLY StrataAddonError protocol codes.
            api.failure = AppleResponseFailure(operation:.profile,reason:.httpStatus,httpStatus:503,resultCode:code)
            do { _ = try await call(); preconditionFailure("HTTP failure consumed") }
            catch let error as StrataAddonError where error.text.contains("(\(code))") { preconditionFailure("HTTP failure entered protocol mutation recovery") }
            catch let error as AppleResponseFailure { check(error.httpStatus == 503 && error.resultCode == code,"HTTP denial cannot provoke protocol recovery") }
        }
        await denied(reply:[:],failure:URLError(.badServerResponse,userInfo:[NSURLErrorFailingURLStringErrorKey:"https://example.invalid/\(marker)"]),expectedCode:URLError.badServerResponse.rawValue)
        api.failure = URLError(.cancelled,userInfo:[NSURLErrorFailingURLStringErrorKey:marker]); let oldLogs = StrataRefreshLog.events
        do { _ = try await call(); preconditionFailure("cancel not propagated") }
        catch is CancellationError { check(StrataRefreshLog.events == oldLogs && owner.signoutCount == 1,"cancellation distinctly propagated without failed diagnostic") }
        catch { preconditionFailure("wrong cancellation error type") }
        api.failure = nil
        let account = try JSONDecoder().decode(Account.self, from: Data("{\"email\":\"fixture@example.invalid\",\"personId\":123}".utf8))
        let rows = [["name":"Fixture","teamId":"TEST123456","type":"Individual"]]
        for code: Any in [0,"0"] {
            api.reply = ["resultCode":code, "teams":rows]
            let prior = api.requests
            let teams = try await api.fetchTeamsForAccount(account:account,session:session)
            check(teams.count == 1 && teams[0].identifier == "TEST123456" && api.requests == prior+1,"canonical team success")
        }
        api.reply = ["teams":rows]
        let direct = try await api.fetchTeamsForAccount(account:account,session:session)
        check(direct.count == 1,"valid team resource with omitted resultCode")
        for contradictory: [String:Any] in [["resultCode":1100,"teams":rows,"error":marker],
                                             ["resultCode":"8220","teams":rows],
                                             ["resultCode":true,"teams":rows],
                                             ["resultCode":0,"teams":rows,"errors":[marker]],
                                             ["error":marker]] {
            api.reply = contradictory
            let previous = api.requests
            do { _ = try await api.fetchTeamsForAccount(account:account,session:session); preconditionFailure("team denial consumed") }
            catch let e as AppleResponseFailure { check(e.operation == .teams && safe(e.localizedDescription) && api.requests == previous+1,"team denial not consumed, no retry or raw response") }
            catch { preconditionFailure("untyped team denial") }
        }
        api.failure = nil
        let team = Team(name:"Fixture",identifier:"TEST123456",type:.individual,account:account)
        let row:[String:Any] = ["identifier":"fixture.example","appIdId":"opaqueA"]
        api.reply = ["resultCode":0,"appIds":[row]]
        var prior = api.requests
        let ids = try await owner.registeredAppIDs(session:session,team:team)
        check(ids.count == 1 && api.requests == prior+1,"actual inventory wrapper returns valid rows with one lookup")
        api.reply = ["resultCode":"0","appIds":[]]; prior = api.requests
        let empty = try await owner.registeredAppIDs(session:session,team:team)
        check(empty.isEmpty && api.requests == prior+1,"actual inventory wrapper distinguishes explicit empty")
        for reply:[String:Any] in [["resultCode":0],["resultCode":0,"appIds":[row,row]],["resultCode":0,"appIds":[["identifier":marker]]]] {
            api.reply = reply; prior = api.requests
            do { _ = try await owner.registeredAppIDs(session:session,team:team); preconditionFailure("inventory could be misread as absence") }
            catch let e as AppleResponseFailure { check(e.operation == .appIDs && safe(e.localizedDescription) && api.requests == prior+1,"actual missing/ambiguous inventory fails closed") }
        }
        print("\(count) actual portal/teams boundary checks passed")
    }
}
