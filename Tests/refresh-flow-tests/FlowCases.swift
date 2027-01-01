import Foundation
let fixed = Date(timeIntervalSince1970: 2000000000)
func ent(_ id: String, cap: Bool = true) -> [String:Any] { var d: [String: Any] = ["application-identifier": teamID+"."+id,"com.apple.developer.team-identifier":teamID]; if cap {d["cap"] = true}; return d }
func data(_ id: String, _ delay: Double, cap: Bool = true, cert: Data = leaf, device: String = phone, uuid: String = UUID().uuidString) -> Data {
  try! PropertyListSerialization.data(fromPropertyList: ["UUID": uuid, "ExpirationDate": fixed.addingTimeInterval(delay), "DeveloperCertificates":[cert], "ProvisionedDevices":[device], "Entitlements":ent(id,cap:cap)] as [String:Any],format:.xml,options:0)
}
func row(_ id: String, _ profile: Data) -> StrataHomeScreenApp {
  .init(id:id,name:id,version:"1",profile:profile,certificate:leaf,signedEntitlements:try! PropertyListSerialization.data(fromPropertyList:ent(id),format:.binary,options:0))
}

@main struct Test {
 @MainActor static func main() async {
   let id="test.compat", old=data(id,0), next=data(id,1200), later=data(id,2400),
       signer="Apple Development: User", instance="/private/var/containers/Bundle/Application/"+UUID().uuidString+"/App.app",
       build="17"
   let original = row(id,old)
   var enrolled=original; enrolled.profileOnlyCompatibility=true; enrolled.installInstance=instance
   enrolled.installBuild=build; enrolled.installSignerIdentity=signer
   enrolled.installEntitlements=original.signedEntitlements
   let metadata: [String:Any]=["id":id,"version":"1","bundleInstance":instance,"buildVersion":build,
      "signerIdentity":signer,"continuityAllowed":true,"osEntitlements":ent(id)]
   func inv(_ profiles: [Data], _ row: [String:Any]? = nil, complete: Bool = true) -> [String:Any] {
      ["device":phone, "apps":[row ?? metadata], "profiles":profiles, "profilesComplete":complete]
   }
   var count=0
   func ok(_ condition: Bool, _ why:String) {precondition(condition,why);count+=1}
   let store=StrataHomeScreenApps.shared, acc=StrataAppleAccount(), tunnel=StrataAppleAccount.Tunnel()
   var plan=StrataAppleAccount.RenewalPlan(); plan.registered=[["identifier":id,"appIdId":"APPLE1"]]
   StrataSelfRefresh.raw=inv([old]); acc.next=[id:next]
   store.apps=[original]; StrataLegacyRefreshDiscovery.live=[]
   let defaultReject=await acc.prepareHomeScreenApps(plan:plan){_ in}
   ok(defaultReject.apps.isEmpty && defaultReject.problems.count==1 && acc.requested.isEmpty,"strict record does not silently use compatibility")
   store.apps=[enrolled]
   let good=await acc.prepareHomeScreenApps(plan:plan){_ in}
   ok(good.apps.count==1 && good.problems.isEmpty && good.apps[0].preparedFromUUID==StrataProfile(data:old)!.uuid,"explicit compatibility prepares")
   let candidate=good.apps[0], newUUID=StrataProfile(data:next)!.uuid
   StrataSelfRefresh.refusal=[newUUID]
   let partial=await acc.applyHomeScreenProfiles([candidate],tunnel:tunnel)
   ok(partial.retry.count==1 && partial.installed.isEmpty && partial.problems.count==1,"uncertain submission retained")
   StrataSelfRefresh.raw=inv([old,next]); StrataSelfRefresh.refusal=[]
   let recover=await acc.applyHomeScreenProfiles(partial.retry,tunnel:tunnel)
   ok(recover.installed==[id] && recover.retry.isEmpty && StrataSelfRefresh.installs==[newUUID],"exact readback recovery no resubmission")
   acc.next=[id:later]
   let future=await acc.prepareHomeScreenApps(plan:plan){_ in}
   ok(future.apps.count==1 && future.problems.isEmpty,"known repeated same-certificate history accepted")
   let prepared=future.apps[0]
   let before=StrataSelfRefresh.installs
   for changed in [
      ("bundleInstance","other"),("buildVersion","18"),("version","2"),("signerIdentity","other"),("continuityAllowed",false),
      ("osEntitlements",ent(id,cap:false)),("certificate",Data([99]))
   ] as [(String,Any)] {
      var altered=metadata; altered[changed.0]=changed.1; StrataSelfRefresh.raw=inv([old,next],altered)
      let bad=await acc.applyHomeScreenProfiles([prepared],tunnel:tunnel)
      ok(bad.installed.isEmpty && bad.problems.count==1 && bad.retry.isEmpty && StrataSelfRefresh.installs==before,"continuity changed: "+changed.0)
   }
   var direct=metadata; direct["continuityAllowed"]=false; direct["certificate"]=leaf; StrataSelfRefresh.raw=inv([old,next],direct)
   let directOK=await acc.applyHomeScreenProfiles([prepared],tunnel:tunnel)
   ok(directOK.installed==[id] && directOK.problems.isEmpty,"strict proof now available and agrees")
   var synced=enrolled; synced.profile=next; store.apps=[synced]
   let badGroups:[[Data]]=[[old,next,data(id+".extension",3000)],[old,next,data("test.*",3000)],[old,next,data(id,3000,cert:Data([88]))],
      [old,next,data(id,9000)],[old,next,data(id,1100,uuid:newUUID)],[old,next,Data([1,2])]]
   let checkpoint=StrataSelfRefresh.installs
   for group in badGroups {
      StrataSelfRefresh.raw=inv(group)
      let bad=await acc.applyHomeScreenProfiles([prepared],tunnel:tunnel)
      ok(bad.installed.isEmpty && bad.problems.count==1 && bad.retry.isEmpty && StrataSelfRefresh.installs==checkpoint,"ambiguous/related/unknown profile")
   }
   StrataSelfRefresh.raw=inv([old,next],complete:false)
   let incomplete=await acc.applyHomeScreenProfiles([prepared],tunnel:tunnel)
   ok(incomplete.installed.isEmpty && incomplete.problems.count==1 && incomplete.retry.isEmpty,"incomplete profile inventory")
   StrataSelfRefresh.raw=inv([old,next])
   for invalid in [data(id,5000,cap:false),data(id,5000,device:"000081100000111122220000"),data(id,5000,cert:Data([5]))] {
       var bad=prepared;bad.profile=invalid
       let reject=await acc.applyHomeScreenProfiles([bad],tunnel:tunnel)
       ok(reject.installed.isEmpty && reject.problems.count==1 && reject.retry.isEmpty && StrataSelfRefresh.installs==checkpoint,"inconsistent new profile")
   }
   var noApp=plan; noApp.registered=[]
   let requests=acc.requested.count
   let noReg=await acc.prepareHomeScreenApps(plan:noApp){_ in}
   ok(noReg.apps.isEmpty && noReg.problems.count==1 && acc.requested.count==requests,"compatibility does not create missing App ID")
   store.apps=[original]
   let optout=await acc.applyHomeScreenProfiles([prepared],tunnel:tunnel)
   ok(optout.installed.isEmpty && optout.problems.count==1 && StrataSelfRefresh.installs==checkpoint,"original compatibility choice invalidated")

   // Mixed selection: count the real prepare path's calls across a stubbed device boundary.
   var strict = original; strict.profileOnlyCompatibility=nil
   let b="test.separate", oldB=data(b,0), nextB=data(b,1200)
   var other = row(b,oldB); other.profileOnlyCompatibility=true; other.installInstance=instance
   other.installBuild=build; other.installSignerIdentity=signer; other.installEntitlements=other.signedEntitlements
   var metaB=metadata; metaB["id"]=b; metaB["osEntitlements"]=ent(b)
   var combined=inv([old,oldB]); combined["apps"]=[metadata,metaB]
   StrataSelfRefresh.raw=combined; StrataSelfRefresh.scopes=[]
   store.apps=[strict,other]; StrataLegacyRefreshDiscovery.live=[strict]
   acc.next=[id:next,b:nextB]; plan.registered.append(["identifier":b,"appIdId":"APPLE2"])
   let mixed=await acc.prepareHomeScreenApps(plan:plan){_ in}
   ok(Set(mixed.apps.map(\.id))==[id,b] && mixed.problems.isEmpty && StrataSelfRefresh.scopes==[[id,b]],"mixed preparation: one native scan and exact results")
   StrataSelfRefresh.raw=inv([oldB],metaB); StrataSelfRefresh.scopes=[]
   let applied=await acc.applyHomeScreenProfiles(mixed.apps,tunnel:tunnel)
   ok(Set(applied.installed)==[id,b] && StrataSelfRefresh.scopes==[[b]],"apply re-reads compatibility app live, strict uses independent signer discovery")

   // A profile that the native bridge could identify but Swift cannot decode must never be guessed or ignored.
   store.apps=[enrolled,other]; StrataSelfRefresh.raw=combined; StrataSelfRefresh.raw["profiles"]=[old,oldB,Data([99])]
   StrataSelfRefresh.scoped=[id:inv([old,Data([99])]),b:inv([oldB],metaB)]; StrataSelfRefresh.scopes=[]
   let isolated=await acc.prepareHomeScreenApps(plan:plan){_ in}
   ok(isolated.apps.map(\.id)==[b] && isolated.problems.count==1 && StrataSelfRefresh.scopes==[[id,b],[id],[b]],"unattributable malformed profile: rescan individually; only affected app fails")
   StrataSelfRefresh.scoped=[:]; StrataSelfRefresh.raw=combined; StrataSelfRefresh.raw["profiles"]=[old,oldB,data("test.*",1000)]
   let conflict=await acc.prepareHomeScreenApps(plan:plan){_ in}
   ok(conflict.apps.isEmpty && conflict.problems.count==2,"covering wildcard affects both apps even in shared snapshot")
   store.apps=[other]; StrataSelfRefresh.raw=inv([oldB],metaB); acc.beforeLookup={store.apps=[]}
   let removed=await acc.prepareHomeScreenApps(plan:plan){_ in}
   ok(removed.apps.isEmpty && removed.problems.count==1,"selection removed during portal call cannot prepare a candidate")
   acc.beforeLookup=nil; store.apps=[other]; StrataSelfRefresh.scopes=[]
   let stopped = Task { @MainActor in await acc.prepareHomeScreenApps(plan:plan){_ in} }
   stopped.cancel(); let cancelled=await stopped.value
   ok(cancelled.apps.isEmpty && !cancelled.problems.isEmpty,"cancelled prepare cannot queue or apply")
   ok(StrataRefreshLog.events.contains(where: {$0.hasPrefix("timing prepare-apps:") && $0.contains("inventory=") && $0.contains("total=")}),"timing report from actual prepare path")
   ok(!StrataRefreshLog.events.contains(where: {$0.contains(id) || $0.contains(phone) || $0.contains(signer)}),"timing lines contain no identifying values")
   print("\(count) mocked continuity checks passed")
 }
}
