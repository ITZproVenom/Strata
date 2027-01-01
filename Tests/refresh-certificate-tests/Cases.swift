import Foundation
typealias AppleAPISession=String
struct Team {let identifier:String}
struct StrataAddonError: LocalizedError { let text:String;init(_ s:String){text=s};var errorDescription:String?{text} }
@MainActor enum StrataInstallSigning {
    struct Signing {var certificateSerials = Set<String>()}
    static var current=Signing()
    static func normalize(_ s:String)->String{s.uppercased()}
}
@MainActor final class StrataAppleAccount {
    struct CertificateRow {let id:String,name:String,machine:String,serial:String,rawSerial:String;let expires:Date?}
    var status="",busy=false,canBeginAccountAction=true
    var refreshTeamID:String?="A",sessionTeam="A",sessions=0
    var response:[String:Any]=["certificates":[]]
    var deny=false,failRead=false,requests=[String]()
    let row=CertificateRow(id:"abc",name:"Sample",machine:"Test",serial:"123",rawSerial:"123",expires:nil)
    lazy var certificates = [row]
    func activeSession()async throws->(String,Team){sessions+=1;return ("mock",Team(identifier:sessionTeam))}
    func portal(_ endpoint:String,_ parameters:[String:String]=[:],session:String,team:Team)async throws->[String:Any]{
        requests.append(endpoint)
        if endpoint.contains("revoke") {precondition(parameters["serialNumber"]=="123");if deny {throw StrataAddonError("Apple refused")} ;return [:]}
        precondition(endpoint.contains("list"));if failRead{throw StrataAddonError("failed")};return response
    }
}
@main struct Cases {
 @MainActor static func main()async{
    var n=0;func check(_ value:Bool){precondition(value);n+=1}
    func finish(_ a:StrataAppleAccount)async{a.revoke(a.row);while a.busy {await Task.yield()}}
    let blocked=StrataAppleAccount();blocked.canBeginAccountAction=false;await finish(blocked);check(blocked.sessions==0)
    let protected=StrataAppleAccount();StrataInstallSigning.current.certificateSerials=["123"];await finish(protected);check(protected.status.contains("won't"));check(protected.requests.isEmpty);StrataInstallSigning.current.certificateSerials=[]
    let unknown=StrataAppleAccount();await finish(unknown);check(unknown.status.contains("No certificate was revoked"));check(unknown.requests.isEmpty)
    StrataInstallSigning.current.certificateSerials=["A98"]
    let wrong=StrataAppleAccount();wrong.sessionTeam="B";await finish(wrong);check(wrong.requests.isEmpty);check(wrong.status.contains("changed"))
    let denied=StrataAppleAccount();denied.deny=true;await finish(denied);check(denied.status.contains("refused"));check(denied.requests.count==1);check(!denied.certificates.isEmpty)
    let fail=StrataAppleAccount();fail.failRead=true;await finish(fail);check(fail.status.contains("couldn't be verified"));check(fail.requests.count==2);check(!fail.certificates.isEmpty)
    for bad in [[String:Any](),["certificates":[["name":"No serial"]]],["certificates":[["serialNumber":""]]],["certificates":"malformed"]] {
        let a=StrataAppleAccount();a.response=bad;await finish(a);check(a.status.contains("couldn't be verified"));check(!a.certificates.isEmpty);check(a.requests.count==2)
    }
    for raw in ["garbage","G12Z3","   ","!","0000","-1","0x123","１２３","01:23:",":01:23","1:23","000:01","0 123",String(repeating:"a",count:41)] {
        let a=StrataAppleAccount();a.response=["certificates":[["serialNumber":raw]]];await finish(a)
        check(a.status.contains("couldn't be verified"));check(a.certificates.first?.serial=="123");check(a.requests.count==2)
    }
    let ambiguous:[[[String:Any]]] = [
        [["serialNumber":"A1"],["serialNum":"00:a1"]],
        [["serialNumber":"A1","certificateId":"same"],["serialNumber":"A2","certificateId":"same"]],
        [["serialNumber":"A1","serialNum":"123"]],
        [["serialNumber":"A1","serialNum":123]],
        [["serialNumber":"A1","certificateId":"   "]]
    ]
    for rows in ambiguous {
        let a=StrataAppleAccount();a.response=["certificates":rows];await finish(a)
        check(a.status.contains("couldn't be verified"));check(a.certificates.first?.serial=="123");check(a.requests.count==2)
    }
    let alias=StrataAppleAccount();alias.response=["certificates":[["serialNumber":"00:01:23","serialNum":"0123"]]];await finish(alias)
    check(alias.status.contains("not confirmed"));check(alias.certificates.first?.serial=="123");check(alias.requests.count==2)
    let other=StrataAppleAccount();other.response=["certificates":[["serialNumber":"0a:FC"]]];await finish(other)
    check(other.status.hasPrefix("Revoked "));check(other.certificates.first?.serial=="AFC");check(other.requests.count==2)
    let still=StrataAppleAccount();still.response=["certificates":[["serialNum":"123"]]];await finish(still);check(still.status.contains("not confirmed"));check(still.certificates.count==1)
    let gone=StrataAppleAccount();await finish(gone);check(gone.status.hasPrefix("Revoked "));check(gone.certificates.isEmpty);check(gone.sessions==1);check(gone.requests.count==2)
    print("Certificate actions: \(n) assertions passed against production read/revoke control flow")
 }
}
