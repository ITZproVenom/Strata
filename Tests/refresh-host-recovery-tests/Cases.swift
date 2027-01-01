import Foundation
// No host files, accounts, network or profile installation. One isolated serial test operation at a time.
private let leaf = Data([17]), phone = "000081100000111122223333", team = "TEAM2B3X5Z", bid = "TEAM2B3X5Z.local.test"
private let fresh = Data([2]), old = Data([1]), sameUUIDOtherBytes = Data([3])
struct StrataAddonError: LocalizedError { let text: String; init(_ s:String){text=s}; var errorDescription:String?{text} }
struct StrataProfile {
    let data:Data
    var uuid:String { data == old ? "00000000-0000-4000-8000-000000000001" : "00000000-0000-4000-8000-000000000002" }
    var expiration:Date { Date(timeIntervalSince1970: data == old ? 2_100_000_000 : 2_100_100_000) }
    let applicationIdentifier=bid, devices:Set<String>=[phone], certificates=[leaf]
    init?(data:Data) { guard [old,fresh,sameUUIDOtherBytes].contains(data) else{return nil};self.data=data }
    init?(file:URL){ data=old }
    static func allows(_ p:String,_ x:String)->Bool { p==x }
    func missing(signed:[String:Any],previous:Self)->[String]{[]}
}
struct StrataPreparedRefresh {
    let teamID=team,profiles=[fresh],signedAppIDs:Set<String>=[bid],expires=StrataProfile(data:fresh)!.expiration
    var hasVerifiedHost=false
    func checkCurrent()throws{}
    static func invalid(_ message:String)->StrataAddonError{StrataAddonError(message)}
}
@MainActor final class StrataAppleAccount { struct Tunnel {let pairing="",address="";let port:UInt16=1} }
enum StrataRefreshLog {
    @MainActor static var events:[String]=[]
    static func add(_ text:String){/* fixed strings tested via UI below */ }
    @MainActor struct Timings { mutating func mark(_ s:StaticString){};func finish(_ s:StaticString){} }
}
enum StrataSelfRefresh {
    enum Mode {case normal,afterWriteError,finalReadError,wrongReadDevice,wrongReadBytes,noReadBytes,cancelled,cancelAfterWrite}
    static var mode=Mode.normal, installed:[Data]=[], count=0, reads=0
    static func reset(_ m:Mode){mode=m;installed=[];count=0;reads=0}
    static var failure:NSError {NSError(domain:"StrataRefresh",code:1,userInfo:[NSLocalizedDescriptionKey:"PRIVATE RAW RESPONSE", "StrataDeviceStage":"Reading the installed profiles back","StrataDeviceCode":7])}
    static func installedEntitlements(inApp:URL)->Any {["":["application-identifier":bid]]}
    static func installedSigningCertificate(bundle:String,inApp:URL)->Data?{leaf}
    static func hostRefreshInventory(team:String,identifiers:Set<String>,pairingFile:String,address:String,port:UInt16)throws->[String:Any]{
        reads += 1
        if reads>1, mode == .finalReadError {throw failure}
        let data = reads>1 && mode == .wrongReadBytes ? [sameUUIDOtherBytes] : ((reads>1 && mode == .noReadBytes) ? [] : installed)
        return ["device":reads>1 && mode == .wrongReadDevice ? "000081199999111122223333" : phone,"profiles":data]
    }
    static func installProfiles(_ data:[Data],uuids:[String],pairingFile:String,address:String,port:UInt16,progress:(Double,String)->Void)throws{
        precondition(data==[fresh]);count+=1
        if mode == .cancelled {throw CancellationError()}
        installed=data
        if mode == .cancelAfterWrite {throw CancellationError()}
        if mode == .afterWriteError {throw failure}
    }
}
@main struct Cases {
 @MainActor static func main()async{
    let a=StrataAppleAccount(),p=StrataPreparedRefresh()
    var n=0
    func check(_ yes:Bool){precondition(yes);n+=1}
    func attempt(_ state:StrataPreparedRefresh)async->String{
        do {try await a.verifyHost(state,tunnel:.init()){_,_ in};return "verified"}
        catch is CancellationError{return "cancelled"} catch{return error.localizedDescription}
    }
    StrataSelfRefresh.reset(.normal)
    check(await attempt(p)=="verified");check(StrataSelfRefresh.count==1 && StrataSelfRefresh.reads==2)
    StrataSelfRefresh.reset(.afterWriteError)
    var msg=await attempt(p)
    check(msg.contains("didn't confirm"));check(msg.contains("code 7"));check(!msg.contains("PRIVATE"))
    check(StrataSelfRefresh.count==1 && StrataSelfRefresh.reads==1)
    StrataSelfRefresh.mode = .normal
    check(await attempt(p)=="verified");check(StrataSelfRefresh.count==1 && StrataSelfRefresh.reads==2)
    StrataSelfRefresh.reset(.finalReadError)
    msg=await attempt(p);check(msg.contains("Refresh is not confirmed"));check(!msg.contains("PRIVATE"))
    StrataSelfRefresh.mode = .normal
    check(await attempt(p)=="verified");check(StrataSelfRefresh.count==1)
    for mode in [StrataSelfRefresh.Mode.wrongReadDevice,.wrongReadBytes,.noReadBytes]{
        StrataSelfRefresh.reset(mode);check((await attempt(p)).contains("refresh is not confirmed"));check(StrataSelfRefresh.count==1)
    }
    for mode in [StrataSelfRefresh.Mode.cancelled,.cancelAfterWrite] {
        StrataSelfRefresh.reset(mode);check(await attempt(p)=="cancelled");check(StrataSelfRefresh.count==1)
    }
    StrataSelfRefresh.reset(.normal);StrataSelfRefresh.installed=[sameUUIDOtherBytes]
    check((await attempt(p)).contains("conflicting"));check(StrataSelfRefresh.count==0)
    var resumed=p;resumed.hasVerifiedHost=true;StrataSelfRefresh.reset(.normal)
    check((await attempt(resumed)).contains("no longer installed"));check(StrataSelfRefresh.count==0)
    let bad=NSError(domain:"StrataRefresh",code:1,userInfo:["StrataDeviceStage":"PRIVATE","StrataDeviceCode":24])
    check(StrataDeviceRefreshDiagnostic.suffix(bad)=="")
    print("Host recovery: \(n) assertions passed against production verifyHost with device boundary doubles")
 }
}
