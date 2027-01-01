#import "StrataSelfRefresh.h"
#import "idevice.h"
#import "../../LiveContainer/LCMachOUtils.h"
#import "../../ZSign/StrataSignatureProof.h"
#import <dlfcn.h>
#import <Security/Security.h>
#import "../../Vendor/StosSign/Sources/StosSign_CodeSign/include/SecCode.h"
#import "../../Vendor/StosSign/Sources/StosSign_CodeSign/include/SecStaticCode.h"
#include <arpa/inet.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>
@import StosSign_CodeSign;

static NSError *StrataRefreshError(NSString *message) {
    return [NSError errorWithDomain:@"StrataRefresh" code:1 userInfo:@{NSLocalizedDescriptionKey: message}];
}
static BOOL StrataIdeviceFailed(struct IdeviceFfiError *error, NSString *step, NSError **out) {
    if (!error) return NO;
    NSString *message = error->message ? @(error->message) : @"unknown error";
    // Separate the static stage and numeric result from the vendor's free-form text.
    // Callers producing refresh diagnostics never need to log an untrusted message or payload.
    if (out) *out = [NSError errorWithDomain:@"StrataRefresh" code:1 userInfo:@{
        NSLocalizedDescriptionKey: [NSString stringWithFormat:@"%@: %@ (%d)", step, message, error->code],
        @"StrataDeviceStage": step, @"StrataDeviceCode": @(error->code)
    }];
    idevice_error_free(error);
    return YES;
}

static NSDictionary *StrataLiveSignature(NSURL *bundle, NSString *identifier, NSDictionary *entitlements, BOOL *unavailable);

@interface StrataSelfRefresh ()
+ (NSDictionary<NSString *, id> *)readRefreshInventoryForTeam:(NSString *)team only:(NSSet<NSString *> *)identifiers hostIDs:(NSSet<NSString *> *)hostIDs
            pairingFile:(NSString *)pairingPath address:(NSString *)address port:(uint16_t)port error:(NSError **)error;
@end

@implementation StrataSelfRefresh

+ (NSDictionary<NSString *, NSString *> *)bundleIdentifiersInApp:(NSURL *)app {
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    NSString *main = [NSDictionary dictionaryWithContentsOfURL:[app URLByAppendingPathComponent:@"Info.plist"]][@"CFBundleIdentifier"];
    if (main) result[@""] = main;
    NSURL *plugins = [app URLByAppendingPathComponent:@"PlugIns"];
    for (NSURL *ext in [NSFileManager.defaultManager contentsOfDirectoryAtURL:plugins includingPropertiesForKeys:nil options:0 error:nil]) {
        if (![ext.pathExtension isEqualToString:@"appex"]) continue;
        NSString *identifier = [NSDictionary dictionaryWithContentsOfURL:[ext URLByAppendingPathComponent:@"Info.plist"]][@"CFBundleIdentifier"];
        if (identifier) result[[@"PlugIns" stringByAppendingPathComponent:ext.lastPathComponent]] = identifier;
    }
    return result;
}

+ (NSURL *)copyInstalledAppTo:(NSURL *)directory error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSURL *payload = [directory URLByAppendingPathComponent:@"Payload" isDirectory:YES];
    [fm removeItemAtURL:directory error:nil];
    if (![fm createDirectoryAtURL:payload withIntermediateDirectories:YES attributes:nil error:error]) return nil;
    NSURL *destination = [payload URLByAppendingPathComponent:NSBundle.mainBundle.bundleURL.lastPathComponent];
    if (![fm copyItemAtURL:NSBundle.mainBundle.bundleURL toURL:destination error:error]) return nil;
    return destination;
}

static NSDictionary *StrataCurrentEntitlements(NSString *executable) {
    NSString *xml = getExecutableEntitlementXML(executable);
    if (!xml.length) return @{};
    NSDictionary *plist = [NSPropertyListSerialization propertyListWithData:[xml dataUsingEncoding:NSUTF8StringEncoding] options:0 format:NULL error:nil];
    return [plist isKindOfClass:NSDictionary.class] ? plist : @{};
}

static NSURL *StrataExecutable(NSURL *app, NSString *relative) {
    NSURL *bundle = relative.length ? [app URLByAppendingPathComponent:relative] : app;
    NSString *name = [NSDictionary dictionaryWithContentsOfURL:[bundle URLByAppendingPathComponent:@"Info.plist"]][@"CFBundleExecutable"];
    return name.length ? [bundle URLByAppendingPathComponent:name] : nil;
}
+ (NSDictionary<NSString *, NSDictionary *> *)installedEntitlementsInApp:(NSURL *)app {
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    for (NSString *relative in [self bundleIdentifiersInApp:app]) result[relative] = StrataCurrentEntitlements(StrataExecutable(app, relative).path);
    return result;
}
+ (NSData *)installedSigningCertificateForBundle:(NSString *)relative inApp:(NSURL *)app {
    // This portable signature helper is ONLY for the already-installed host
    // and one of its actual extensions, never a foreign installation or IPA.
    NSURL *own = NSBundle.mainBundle.bundleURL.URLByResolvingSymlinksInPath;
    if (![own.path isEqualToString:app.URLByResolvingSymlinksInPath.path]) return nil;
    NSString *identifier = [self bundleIdentifiersInApp:own][relative];
    if (!identifier.length) return nil;
    NSURL *bundle = relative.length ? [own URLByAppendingPathComponent:relative] : own;
    // A symlinked extension could refer outside the actual installed host.
    if (![bundle.URLByResolvingSymlinksInPath.path isEqualToString:bundle.path] ||
        (relative.length && ![bundle.URLByDeletingLastPathComponent.path
                          isEqualToString:[own URLByAppendingPathComponent:@"PlugIns"].path])) return nil;
    NSURL *executable = StrataExecutable(own, relative);
    if (!executable || ![executable.URLByResolvingSymlinksInPath.URLByDeletingLastPathComponent.path
                         isEqualToString:bundle.URLByResolvingSymlinksInPath.path]) return nil;
    NSDictionary *entitlements = StrataCurrentEntitlements(executable.path);
    if (!entitlements.count) return nil;

    NSURL *library = [own URLByAppendingPathComponent:@"Frameworks/ZSign.dylib"];
    if (![library.URLByResolvingSymlinksInPath.path isEqualToString:library.path]) return nil;
    void *handle = dlopen(library.path.fileSystemRepresentation, RTLD_LOCAL | RTLD_LAZY);
    StrataVerifiedMachOIdentityCopy extract = handle ? (StrataVerifiedMachOIdentityCopy)dlsym(handle, "StrataCopyVerifiedMachOIdentity") : NULL;
    if (!extract) {
        if (handle) dlclose(handle);
        // Compatibility with an older binary lacking the helper. Still require
        // full cryptographic proof; never infer from the embedded profile.
        return StrataLiveSignature(bundle, identifier, entitlements, NULL)[@"certificate"];
    }
    NSData *data = [NSData dataWithContentsOfURL:executable options:NSDataReadingMappedIfSafe error:nil];
    uint8_t *certificate = NULL, *xml = NULL;
    size_t certificateLength = 0, xmlLength = 0;
    BOOL ok = data.length && extract(data.bytes, data.length, &certificate, &certificateLength, &xml, &xmlLength) == 1;
    NSData *der = ok && certificate && certificateLength ? [NSData dataWithBytes:certificate length:certificateLength] : nil;
    NSData *xmlData = ok && xml && xmlLength ? [NSData dataWithBytes:xml length:xmlLength] : nil;
    free(certificate); free(xml); dlclose(handle);
    if (!der || !xmlData) return nil;
    NSDictionary *proved = [NSPropertyListSerialization propertyListWithData:xmlData options:0 format:NULL error:nil];
    if (![proved isKindOfClass:NSDictionary.class] || ![proved isEqualToDictionary:entitlements]) return nil;
    return der;
}
+ (BOOL)bundle:(NSString *)relative inApp:(NSURL *)app isSignedWithAnyOf:(NSArray<NSData *> *)certificates {
    NSData *actualLeaf = [self installedSigningCertificateForBundle:relative inApp:app];
    return actualLeaf && [certificates containsObject:actualLeaf];
}

static BOOL StrataSignBundle(NSURL *bundle, const char *p12Path, const char *password, NSURL *_Nullable profile, NSDictionary *_Nullable wanted, NSError **error) {
    NSString *executableName = [NSDictionary dictionaryWithContentsOfURL:[bundle URLByAppendingPathComponent:@"Info.plist"]][@"CFBundleExecutable"];
    NSDictionary *entitlements = !profile ? @{} : wanted ?: executableName ? StrataCurrentEntitlements([bundle URLByAppendingPathComponent:executableName].path) : @{};
    if (profile) {
        NSURL *embedded = [bundle URLByAppendingPathComponent:@"embedded.mobileprovision"];
        [NSFileManager.defaultManager removeItemAtURL:embedded error:nil];
        if (![NSFileManager.defaultManager copyItemAtURL:profile toURL:embedded error:error]) return NO;
    }
    int status = codesign_sign_with_p12_and_mobileprovision(bundle.path.fileSystemRepresentation, p12Path, password, profile.path.fileSystemRepresentation, entitlements);
    if (status != 0) {
        if (error) *error = StrataRefreshError([NSString stringWithFormat:@"Signing %@ failed (%d).", bundle.lastPathComponent, status]);
        return NO;
    }
    return YES;
}

/// Frameworks and loose dylibs inside `container`/Frameworks, innermost first.
static BOOL StrataSignFrameworks(NSURL *container, const char *p12Path, const char *password, NSError **error) {
    NSURL *frameworks = [container URLByAppendingPathComponent:@"Frameworks"];
    for (NSURL *item in [NSFileManager.defaultManager contentsOfDirectoryAtURL:frameworks includingPropertiesForKeys:nil options:0 error:nil]) {
        NSString *ext = item.pathExtension;
        if (![ext isEqualToString:@"framework"] && ![ext isEqualToString:@"dylib"]) continue;
        if ([ext isEqualToString:@"framework"] && !StrataSignFrameworks(item, p12Path, password, error)) return NO;
        if (!StrataSignBundle(item, p12Path, password, nil, nil, error)) return NO;
    }
    return YES;
}

+ (NSDictionary<NSString *, NSDictionary *> *)adoptInstalledIdentityInApp:(NSURL *)app error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSURL *installed = NSBundle.mainBundle.bundleURL;
    NSDictionary *newIDs = [self bundleIdentifiersInApp:app], *oldIDs = [self bundleIdentifiersInApp:installed];
    NSDictionary *oldEntitlements = [self installedEntitlementsInApp:installed];
    NSString *newMain = newIDs[@""], *oldMain = oldIDs[@""];
    if (!newMain.length || !oldMain.length || ![oldEntitlements[@""] count]) {
        if (error) *error = StrataRefreshError(@"The installed Strata's identity couldn't be read. Nothing was changed.");
        return nil;
    }
    NSMutableDictionary *entitlements = [NSMutableDictionary dictionary];
    for (NSString *relative in newIDs) {
        BOOL known = oldIDs[relative] != nil;
        if (relative.length && ![newIDs[relative] hasPrefix:[newMain stringByAppendingString:@"."]]) {
            if (error) *error = StrataRefreshError([NSString stringWithFormat:@"%@ doesn't belong to this Strata.", relative.lastPathComponent]);
            return nil;
        }
        // An extension this Strata doesn't have yet runs with Strata's own permissions, like the installer does it.
        entitlements[relative] = oldEntitlements[known ? relative : @""];
        NSURL *file = [[app URLByAppendingPathComponent:relative] URLByAppendingPathComponent:@"Info.plist"];
        NSMutableDictionary *info = [NSMutableDictionary dictionaryWithContentsOfURL:file];
        info[@"CFBundleIdentifier"] = known ? oldIDs[relative] : [oldMain stringByAppendingString:[newIDs[relative] substringFromIndex:newMain.length]];
        // What the installer wrote (the shared group's name, mostly).
        NSURL *source = known ? [installed URLByAppendingPathComponent:relative] : installed;
        NSDictionary *oldInfo = [NSDictionary dictionaryWithContentsOfURL:[source URLByAppendingPathComponent:@"Info.plist"]];
        for (NSString *key in oldInfo) if ([key hasPrefix:@"ALT"]) info[key] = oldInfo[key];
        NSData *data = info ? [NSPropertyListSerialization dataWithPropertyList:info format:NSPropertyListBinaryFormat_v1_0 options:0 error:error] : nil;
        if (![data writeToURL:file options:NSDataWritingAtomic error:error]) return nil;
    }
    NSString *marker = @"Frameworks/InstallerCompatibility.framework";
    NSURL *oldMarker = [installed URLByAppendingPathComponent:marker], *newMarker = [app URLByAppendingPathComponent:marker];
    NSURL *oldCertificate = [oldMarker URLByAppendingPathComponent:@"ALTCertificate.p12"];
    if ([fm fileExistsAtPath:newMarker.path] && [fm fileExistsAtPath:oldCertificate.path]) {
        NSURL *copy = [newMarker URLByAppendingPathComponent:@"ALTCertificate.p12"], *file = [newMarker URLByAppendingPathComponent:@"Info.plist"];
        [fm removeItemAtURL:copy error:nil];
        if (![fm copyItemAtURL:oldCertificate toURL:copy error:error]) return nil;
        NSMutableDictionary *info = [NSMutableDictionary dictionaryWithContentsOfURL:file];
        NSDictionary *oldInfo = [NSDictionary dictionaryWithContentsOfURL:[oldMarker URLByAppendingPathComponent:@"Info.plist"]];
        for (NSString *key in oldInfo) if ([key hasPrefix:@"ALT"]) info[key] = oldInfo[key];
        NSData *data = info ? [NSPropertyListSerialization dataWithPropertyList:info format:NSPropertyListBinaryFormat_v1_0 options:0 error:error] : nil;
        if (![data writeToURL:file options:NSDataWritingAtomic error:error]) return nil;
    }
    return entitlements;
}

/// Every framework, dylib and extension anywhere in the app, innermost first.
static NSArray<NSURL *> *StrataNestedCode(NSURL *app) {
    NSMutableArray<NSURL *> *found = [NSMutableArray array];
    for (NSURL *item in [NSFileManager.defaultManager enumeratorAtURL:app includingPropertiesForKeys:nil options:0 errorHandler:nil]) {
        NSString *kind = item.pathExtension.lowercaseString;
        if (![@[@"framework", @"dylib", @"appex"] containsObject:kind]) continue;
        // Some "frameworks" only hold resources; there is nothing in them to sign.
        NSURL *executable = [kind isEqualToString:@"dylib"] ? item : StrataExecutable(item, @"");
        if (executable && [NSFileManager.defaultManager fileExistsAtPath:executable.path]) [found addObject:item];
    }
    return [found sortedArrayUsingComparator:^NSComparisonResult(NSURL *a, NSURL *b) { return [@(b.pathComponents.count) compare:@(a.pathComponents.count)]; }];
}
+ (BOOL)signOtherApp:(NSURL *)app p12:(NSData *)p12 password:(NSString *)password profile:(NSData *)profile
applicationIdentifier:(NSString *)applicationIdentifier work:(NSURL *)work error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSURL *secrets = [work URLByAppendingPathComponent:@"signing" isDirectory:YES];
    if (![fm createDirectoryAtURL:secrets withIntermediateDirectories:YES attributes:nil error:error]) return NO;
    BOOL ok = NO;
    @try {
        NSURL *p12URL = [secrets URLByAppendingPathComponent:@"identity.p12"], *profileURL = [secrets URLByAppendingPathComponent:@"app.mobileprovision"];
        // Signing a big app can outlast the screen, and a locked iPhone hides files with complete protection.
        ok = [p12 writeToURL:p12URL options:NSDataWritingAtomic | NSDataWritingFileProtectionCompleteUntilFirstUserAuthentication error:error] && [profile writeToURL:profileURL options:NSDataWritingAtomic error:error];
        const char *p12Path = p12URL.path.fileSystemRepresentation, *pass = password.UTF8String;
        for (NSURL *item in ok ? StrataNestedCode(app) : @[]) {
            BOOL extension = [item.pathExtension.lowercaseString isEqualToString:@"appex"];
            @autoreleasepool { ok = StrataSignBundle(item, p12Path, pass, extension ? profileURL : nil, @{}, error); }
            if (!ok) break;
        }
        if (ok) ok = StrataSignBundle(app, p12Path, pass, profileURL, @{}, error);
    } @finally {
        [fm removeItemAtURL:secrets error:nil];   // never leave the identity on disk
    }
    if (!ok) return NO;
    NSDictionary *signedWith = [self installedEntitlementsInApp:app];
    for (NSString *relative in signedWith) {
        if ([signedWith[relative][@"application-identifier"] isEqual:applicationIdentifier]) continue;
        if (error) *error = StrataRefreshError(@"The signature didn't come out right, so nothing was installed.");
        return NO;
    }
    return signedWith.count > 0;
}

+ (BOOL)signApp:(NSURL *)app p12:(NSData *)p12 password:(NSString *)password profiles:(NSDictionary<NSString *, NSData *> *)profiles
   entitlements:(NSDictionary<NSString *, NSDictionary *> *)entitlements work:(NSURL *)work error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSURL *secrets = [work URLByAppendingPathComponent:@"signing" isDirectory:YES];
    [fm createDirectoryAtURL:secrets withIntermediateDirectories:YES attributes:nil error:nil];
    NSURL *p12URL = [secrets URLByAppendingPathComponent:@"identity.p12"];
    if (![p12 writeToURL:p12URL options:NSDataWritingAtomic | NSDataWritingFileProtectionComplete error:error]) return NO;
    BOOL ok = YES;
    @try {
        const char *p12Path = p12URL.path.fileSystemRepresentation, *pass = password.UTF8String;
        NSMutableDictionary<NSString *, NSURL *> *profileFiles = [NSMutableDictionary dictionary];
        for (NSString *relative in profiles) {
            NSURL *file = [secrets URLByAppendingPathComponent:[NSString stringWithFormat:@"profile-%lu.mobileprovision", (unsigned long)profileFiles.count]];
            if (![profiles[relative] writeToURL:file options:NSDataWritingAtomic error:error]) { ok = NO; break; }
            profileFiles[relative] = file;
        }
        // Extensions first (their own frameworks, then the extension), then Strata's frameworks, then Strata.
        for (NSString *relative in profiles) {
            if (!ok || relative.length == 0) continue;
            NSURL *bundle = [app URLByAppendingPathComponent:relative];
            ok = StrataSignFrameworks(bundle, p12Path, pass, error) && StrataSignBundle(bundle, p12Path, pass, profileFiles[relative], entitlements[relative], error);
        }
        if (ok) ok = StrataSignFrameworks(app, p12Path, pass, error);
        if (ok) {
            if (!profileFiles[@""]) { if (error) *error = StrataRefreshError(@"No profile for Strata itself."); ok = NO; }
            else ok = StrataSignBundle(app, p12Path, pass, profileFiles[@""], entitlements[@""], error);
        }
    } @finally {
        [fm removeItemAtURL:secrets error:nil];   // never leave the identity on disk
    }
    // Safety check before anything is installed: every signed bundle must keep the App ID it has
    // today, and keep the entitlement keys it has today. A failed check leaves the installed Strata untouched.
    if (ok) {
        NSDictionary *ids = [StrataSelfRefresh bundleIdentifiersInApp:app];
        for (NSString *relative in ids) {
            NSURL *bundle = relative.length ? [app URLByAppendingPathComponent:relative] : app;
            NSString *exec = [NSDictionary dictionaryWithContentsOfURL:[bundle URLByAppendingPathComponent:@"Info.plist"]][@"CFBundleExecutable"];
            NSString *installedExec = [(relative.length ? [NSBundle.mainBundle.bundleURL URLByAppendingPathComponent:relative] : NSBundle.mainBundle.bundleURL) URLByAppendingPathComponent:exec ?: @""].path;
            NSDictionary *now = StrataCurrentEntitlements([bundle URLByAppendingPathComponent:exec ?: @""].path);
            NSDictionary *before = StrataCurrentEntitlements(installedExec);
            // An extension that is new in this version is compared with Strata itself.
            if (![NSFileManager.defaultManager fileExistsAtPath:installedExec]) before = StrataCurrentEntitlements(NSBundle.mainBundle.executablePath);
            NSString *appID = now[@"application-identifier"];
            NSSet *missing = [[NSSet setWithArray:before.allKeys] objectsPassingTest:^BOOL(id key, BOOL *stop) { return now[key] == nil; }];
            // With "Use Main Profile" the extensions share Strata's App ID, so compare with today's App ID.
            if (!appID.length || ![appID isEqual:before[@"application-identifier"]] || missing.count) {
                if (error) *error = StrataRefreshError([NSString stringWithFormat:@"Safety check failed for %@ (%@). Nothing was installed.", ids[relative],
                                                        missing.count ? [@"missing " stringByAppendingString:[missing.allObjects componentsJoinedByString:@", "]] : @"wrong App ID"]);
                return NO;
            }
        }
    }
    return ok;
}

+ (NSURL *)zipPayloadIn:(NSURL *)directory error:(NSError **)error {
    dlopen("/System/Library/PrivateFrameworks/PassKitCore.framework/PassKitCore", RTLD_GLOBAL);
    id archiver = [NSClassFromString(@"PKZipArchiver") new];
    NSData *zip = [archiver respondsToSelector:@selector(zippedDataForURL:)] ? [archiver performSelector:@selector(zippedDataForURL:) withObject:directory] : nil;
    if (!zip) { if (error) *error = StrataRefreshError(@"Packing the signed Strata failed."); return nil; }
    NSURL *ipa = [directory.URLByDeletingLastPathComponent URLByAppendingPathComponent:@"Strata-refresh.ipa"];
    return [zip writeToURL:ipa options:NSDataWritingAtomic error:error] ? ipa : nil;
}

static void StrataInstallProgress(uint64_t progress, void *context) {
    void (^block)(double) = (__bridge void (^)(double))context;
    block(MIN(100, progress) / 100.0);
}

// Refresh uses the existing pairing only. idevice's automatic network pairing
// fallback can replace the keys in the borrowed record. A refresh must never
// save those keys or accept a new pairing instead of the explicitly paired one.
static const char *StrataNoPairSetupPIN(void *context) {
    *(BOOL *)context = YES;
    // Returning NULL would make idevice substitute its default PIN ("000000").
    // There is no verify-only mode in the current FFI, so supply a non-PIN
    // value and refuse the resulting session even if setup somehow succeeds.
    return "Interactive pairing required";
}

static void StrataFreePairingBytes(uint8_t *bytes, uintptr_t length) {
    if (!bytes) return;
    volatile uint8_t *cursor = bytes;
    for (uintptr_t i = 0; i < length; i++) cursor[i] = 0;
    idevice_data_free(bytes, length);
}

/// Opens a session with the existing pairing through the loopback VPN.
/// Callers own the two returned handles only on success.
static BOOL StrataOpenTunnel(NSString *pairingPath, NSString *address, uint16_t port, struct AdapterHandle **adapter,
                             struct RsdHandshakeHandle **handshake, NSError **error) {
    *adapter = NULL; *handshake = NULL;
    struct sockaddr_in addr = {0};
    addr.sin_len = sizeof(addr); addr.sin_family = AF_INET; addr.sin_port = htons(port);
    if (!port || inet_pton(AF_INET, address.UTF8String, &addr.sin_addr) != 1) {
        if (error) *error = StrataRefreshError(@"Check the device address and port in built-in JIT settings.");
        return NO;
    }
    struct RpPairingFileHandle *pairing = NULL;
    struct IdeviceFfiError *failure = rp_pairing_file_read(pairingPath.fileSystemRepresentation, &pairing);
    if (failure || !pairing) {
        if (failure) idevice_error_free(failure);
        if (pairing) rp_pairing_file_free(pairing);
        if (error) *error = StrataRefreshError(@"The existing pairing couldn't be read. Check Apple Account & Signing → Pairing File.");
        return NO;
    }

    // Compare canonical serialized state, not the user's original file format,
    // and never expose or persist either in-memory key snapshot.
    uint8_t *before = NULL, *after = NULL;
    uintptr_t beforeLength = 0, afterLength = 0;
    BOOL setupRequested = NO, unchanged = NO;
    failure = rp_pairing_file_to_bytes(pairing, &before, &beforeLength);
    if (!failure && before && beforeLength) {
        failure = tunnel_create_rppairing((const idevice_sockaddr *)&addr, sizeof(addr), "Strata", pairing, StrataNoPairSetupPIN, &setupRequested, adapter, handshake);
        if (!failure && *adapter && *handshake && !setupRequested) {
            failure = rp_pairing_file_to_bytes(pairing, &after, &afterLength);
            unchanged = !failure && after && beforeLength == afterLength && memcmp(before, after, beforeLength) == 0;
        }
    }
    // Raw pairing errors may contain sensitive record details. Do not display or log them.
    if (failure) idevice_error_free(failure);
    StrataFreePairingBytes(before, beforeLength);
    StrataFreePairingBytes(after, afterLength);
    rp_pairing_file_free(pairing);
    if (!unchanged) {
        if (*handshake) rsd_handshake_free(*handshake);
        if (*adapter) adapter_free(*adapter);
        *handshake = NULL; *adapter = NULL;
        if (error) *error = StrataRefreshError(@"The existing pairing couldn't be verified. Check the VPN, or explicitly pair again in Apple Account & Signing → Pairing File. Your saved pairing hasn't been changed.");
    }
    return unchanged;
}

/// The UUIDs of the provisioning profiles installed on this iPhone, or nil when they can't be read.
static NSSet<NSString *> *StrataInstalledProfileUUIDs(struct MisagentClientHandle *client, NSError **error) {
    uint8_t **items = NULL; size_t *lengths = NULL, count = 0;
    if (StrataIdeviceFailed(misagent_copy_all(client, &items, &lengths, &count), @"Reading the installed profiles back", error)) return nil;
    NSMutableSet *uuids = [NSMutableSet set];
    for (size_t i = 0; i < count; i++) {
        NSData *data = [NSData dataWithBytesNoCopy:items[i] length:lengths[i] freeWhenDone:NO];
        NSRange start = [data rangeOfData:[NSData dataWithBytes:"<?xml" length:5] options:0 range:NSMakeRange(0, data.length)];
        if (start.location == NSNotFound) continue;
        NSRange end = [data rangeOfData:[NSData dataWithBytes:"</plist>" length:8] options:0 range:NSMakeRange(start.location, data.length - start.location)];
        if (end.location == NSNotFound) continue;
        NSDictionary *plist = [NSPropertyListSerialization propertyListWithData:[data subdataWithRange:NSMakeRange(start.location, NSMaxRange(end) - start.location)]
                                                                        options:0 format:NULL error:nil];
        NSString *uuid = [plist isKindOfClass:NSDictionary.class] ? plist[@"UUID"] : nil;
        if ([uuid isKindOfClass:NSString.class]) [uuids addObject:uuid.uppercaseString];
    }
    misagent_free_profiles(items, lengths, count);
    return uuids;
}


static NSDictionary *StrataProfilePlist(NSData *data) {
    if (data.length == 0 || data.length >= 4000000) return nil;
    NSRange start = [data rangeOfData:[NSData dataWithBytes:"<?xml" length:5] options:0 range:NSMakeRange(0, data.length)];
    if (start.location == NSNotFound) return nil;
    NSRange end = [data rangeOfData:[NSData dataWithBytes:"</plist>" length:8] options:0
                              range:NSMakeRange(start.location, data.length - start.location)];
    if (end.location == NSNotFound) return nil;
    id value = [NSPropertyListSerialization propertyListWithData:[data subdataWithRange:NSMakeRange(start.location, NSMaxRange(end) - start.location)]
                                                        options:0 format:NULL error:nil];
    return [value isKindOfClass:NSDictionary.class] ? value : nil;
}

static NSDictionary *StrataAppPlist(plist_t node) {
    char *xml = NULL;
    uint32_t length = 0;
    if (!node || plist_to_xml(node, &xml, &length) != 0 || !xml || !length) {
        if (xml) plist_mem_free(xml);
        return nil;
    }
    NSData *data = [NSData dataWithBytes:xml length:length];
    plist_mem_free(xml);
    id value = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil];
    return [value isKindOfClass:NSDictionary.class] ? value : nil;
}

// Read only a path reported by installation_proxy in the same iOS bundle store as
// this process. Never follow a user-supplied path, mount another filesystem or
// try alternate services if ordinary sandbox access is denied.
static NSURL *StrataInstalledBundleURL(id path) {
    if (![path isKindOfClass:NSString.class] || ![path isAbsolutePath]) return nil;
    NSArray *parts = [path pathComponents];
    if ([parts containsObject:@".."] || [parts containsObject:@"."]) return nil;
    NSURL *bundle = [NSURL fileURLWithPath:path isDirectory:YES].URLByResolvingSymlinksInPath;
    NSURL *ours = NSBundle.mainBundle.bundleURL.URLByResolvingSymlinksInPath;
    NSURL *parent = bundle.URLByDeletingLastPathComponent;
    if (![bundle.pathExtension.lowercaseString isEqualToString:@"app"] ||
        ![[NSUUID alloc] initWithUUIDString:parent.lastPathComponent] ||
        ![parent.URLByDeletingLastPathComponent.path isEqualToString:ours.URLByDeletingLastPathComponent.URLByDeletingLastPathComponent.path])
        return nil;
    return bundle;
}

// Only an explicit access-denied result allows compatibility. A missing,
// malformed, incomplete or positively nested bundle is not an unavailable API.
static BOOL StrataReadPermissionDenied(NSError *error) {
    for (NSUInteger depth = 0; error && depth < 4; depth++) {
        if (([error.domain isEqualToString:NSCocoaErrorDomain] && error.code == NSFileReadNoPermissionError) ||
            ([error.domain isEqualToString:NSPOSIXErrorDomain] && (error.code == EACCES || error.code == EPERM))) return YES;
        id underlying = error.userInfo[NSUnderlyingErrorKey];
        error = [underlying isKindOfClass:NSError.class] ? underlying : nil;
    }
    return NO;
}

static BOOL StrataStandaloneBundle(NSURL *bundle, BOOL *unavailable) {
    if (unavailable) *unavailable = NO;
    NSArray *keys = @[NSURLIsDirectoryKey, NSURLIsSymbolicLinkKey, NSURLIsRegularFileKey];
    NSMutableArray<NSURL *> *pending = [NSMutableArray arrayWithObject:bundle];
    NSUInteger visited = 0;
    while (pending.count) {
        NSURL *folder = pending.lastObject;
        [pending removeLastObject];
        NSError *failure = nil;
        NSArray *items = [NSFileManager.defaultManager contentsOfDirectoryAtURL:folder includingPropertiesForKeys:keys options:0 error:&failure];
        if (!items) {
            // If we could open part of the tree, do not let a problematic subfolder
            // override the strict path or hide a known-invalid/nested result.
            if (unavailable && [folder isEqual:bundle] && StrataReadPermissionDenied(failure)) *unavailable = YES;
            return NO;
        }
        for (NSURL *item in items) {
            if (++visited > 30000) return NO;
            NSDictionary *v = [item resourceValuesForKeys:keys error:nil];
            if (!v[NSURLIsSymbolicLinkKey] || [v[NSURLIsSymbolicLinkKey] boolValue] ||
                !v[NSURLIsDirectoryKey] || !v[NSURLIsRegularFileKey]) return NO;
            if ([item.lastPathComponent.lowercaseString isEqualToString:@"embedded.mobileprovision"] && ![folder isEqual:bundle]) return NO;
            if (![v[NSURLIsDirectoryKey] boolValue]) { if (![v[NSURLIsRegularFileKey] boolValue]) return NO; continue; }
            if ([@[@"appex", @"app", @"xpc", @"systemextension", @"dext", @"plugin"] containsObject:item.pathExtension.lowercaseString] ||
                [@[@"plugins", @"extensions", @"watch", @"appclips", @"xpcservices"] containsObject:item.lastPathComponent.lowercaseString]) return NO;
            [pending addObject:item];
        }
    }
    return YES;
}

// Reject positive OS evidence of nested apps/extensions. An absent attribute
// is not absence proof; the compatibility UI explains that explicitly.
static BOOL StrataInventoryHasComponents(NSDictionary *app) {
    for (NSString *key in @[@"PlugInKitPlugins", @"PluginKitPlugins", @"AppExtensions", @"AppClips", @"WatchKitApps", @"Extensions"]) {
        id value = app[key];
        if (!value) continue;
        if ([value isKindOfClass:NSDictionary.class] && ![value count]) continue;
        if ([value isKindOfClass:NSArray.class] && ![value count]) continue;
        return YES;
    }
    return NO;
}

// Related profiles may be different extensions. A covering wildcard profile
// could authorize a different signer. Retain these for ambiguity checks only.
static BOOL StrataProfileRelatedToIDs(NSString *appID, NSSet<NSString *> *ids) {
    NSString *candidate = appID.lowercaseString;
    NSRange star = [candidate rangeOfString:@"*"];
    for (NSString *exact in ids) {
        NSString *key = exact.lowercaseString;
        if ([candidate isEqualToString:key] || [candidate hasPrefix:[key stringByAppendingString:@"."]]) return YES;
        if (star.location != NSNotFound && [key hasPrefix:[candidate substringToIndex:star.location]]) return YES;
    }
    return NO;
}

// Resolve availability at runtime as iOS releases differ. These calls only
// inspect normally-readable code; never use a certificate byte-search, a
// profile's list of eligible certificates, or a display name as signer proof.
static NSDictionary *StrataLiveSignature(NSURL *bundle, NSString *identifier, NSDictionary *browseEntitlements, BOOL *unavailable) {
    if (unavailable) *unavailable = NO;
    __typeof__(&SecStaticCodeCreateWithPath) create = dlsym(RTLD_DEFAULT, "SecStaticCodeCreateWithPath");
    __typeof__(&SecStaticCodeCheckValidity) check = dlsym(RTLD_DEFAULT, "SecStaticCodeCheckValidity");
    __typeof__(&SecCodeCopySigningInformation) info = dlsym(RTLD_DEFAULT, "SecCodeCopySigningInformation");
    const CFStringRef *chainKey = dlsym(RTLD_DEFAULT, "kSecCodeInfoCertificates");
    const CFStringRef *entKey = dlsym(RTLD_DEFAULT, "kSecCodeInfoEntitlementsDict");
    const CFStringRef *idKey = dlsym(RTLD_DEFAULT, "kSecCodeInfoIdentifier");
    if (!create || !check || !info || !chainKey || !*chainKey || !entKey || !*entKey || !idKey || !*idKey) {
        if (unavailable) *unavailable = YES;
        return nil;
    }
    SecStaticCodeRef code = NULL;
    CFDictionaryRef raw = NULL;
    // Strict validation of all architectures and nested code; no network flag.
    const SecCSFlags allArchitecturesNestedStrict = kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate;
    OSStatus result = create((__bridge CFURLRef)bundle, 0, &code);
    if (result == errSecSuccess && code) result = check(code, allArchitecturesNestedStrict, NULL);
    if (result == errSecSuccess && code) result = info(code, kSecCSSigningInformation, &raw);
    if (code) CFRelease(code);
    NSDictionary *signing = CFBridgingRelease(raw);
    if (result == errSecUnimplemented || result == errSecNotAvailable) {
        if (unavailable) *unavailable = YES;
        return nil;
    }
    if (result != errSecSuccess || ![signing isKindOfClass:NSDictionary.class]) return nil;
    NSDictionary *entitlements = signing[(__bridge NSString *)*entKey];
    NSArray *chain = signing[(__bridge NSString *)*chainKey];
    if (![entitlements isKindOfClass:NSDictionary.class] || ![entitlements isEqualToDictionary:browseEntitlements] ||
        ![signing[(__bridge NSString *)*idKey] isEqual:identifier] || ![chain isKindOfClass:NSArray.class] || !chain.count) return nil;
    CFTypeRef leaf = (__bridge CFTypeRef)chain.firstObject;
    if (CFGetTypeID(leaf) != SecCertificateGetTypeID()) return nil;
    NSData *der = CFBridgingRelease(SecCertificateCopyData((SecCertificateRef)leaf));
    return der.length ? @{@"certificate":der, @"entitlements":entitlements} : nil;
}

// This is read from the very same authenticated tunnel used for inventory,
// not a device identifier inferred from the set in a provisioning profile.
static NSString *StrataTunnelUDID(struct AdapterHandle *adapter, struct RsdHandshakeHandle *handshake, NSError **error) {
    struct LockdowndClientHandle *client = NULL;
    plist_t value = NULL; char *str = NULL; NSString *udid = nil;
    if (!StrataIdeviceFailed(lockdownd_connect_rsd(adapter, handshake, &client), @"Opening device identity", error) && client &&
        !StrataIdeviceFailed(lockdownd_get_value(client, "UniqueDeviceID", NULL, &value), @"Reading device identity", error) && value) {
        if (plist_get_node_type(value) == PLIST_STRING) plist_get_string_val(value, &str);
        if (str) udid = [NSString stringWithUTF8String:str];
    }
    if (str) plist_mem_free(str);
    if (value) plist_free(value);
    if (client) lockdownd_client_free(client);
    return udid;
}

+ (NSDictionary<NSString *, id> *)legacyRefreshInventoryForTeam:(NSString *)team only:(NSSet<NSString *> *)identifiers
            pairingFile:(NSString *)pairingPath address:(NSString *)address port:(uint16_t)port error:(NSError **)error {
    return [self readRefreshInventoryForTeam:team only:identifiers hostIDs:nil pairingFile:pairingPath address:address port:port error:error];
}

+ (NSDictionary<NSString *, id> *)hostRefreshInventoryForTeam:(NSString *)team identifiers:(NSSet<NSString *> *)identifiers
            pairingFile:(NSString *)pairingPath address:(NSString *)address port:(uint16_t)port error:(NSError **)error {
    NSMutableSet *ownIDs = [NSMutableSet set];
    NSDictionary *bundles = [self installedEntitlementsInApp:NSBundle.mainBundle.bundleURL];
    for (NSDictionary *entitlements in bundles.allValues) {
        id appID = entitlements[@"application-identifier"];
        if ([appID isKindOfClass:NSString.class] && [appID hasPrefix:[team stringByAppendingString:@"."]]) [ownIDs addObject:appID];
    }
    if (!identifiers.count || ![identifiers isSubsetOfSet:ownIDs]) {
        if (error) *error = StrataRefreshError(@"The requested App IDs aren't verified components of this installation.");
        return nil;
    }
    return [self readRefreshInventoryForTeam:team only:nil hostIDs:identifiers pairingFile:pairingPath address:address port:port error:error];
}

+ (NSDictionary<NSString *, id> *)readRefreshInventoryForTeam:(NSString *)team only:(NSSet<NSString *> *)identifiers hostIDs:(NSSet<NSString *> *)hostIDs
            pairingFile:(NSString *)pairingPath address:(NSString *)address port:(uint16_t)port error:(NSError **)error {
    NSString *host = NSBundle.mainBundle.bundleIdentifier;
    if (!team.length || !host.length) {
        if (error) *error = StrataRefreshError(@"Strata’s installed identity is unavailable.");
        return nil;
    }
    struct AdapterHandle *adapter = NULL; struct RsdHandshakeHandle *handshake = NULL;
    struct MisagentClientHandle *profilesClient = NULL; struct InstallationProxyClientHandle *appsClient = NULL;
    uint8_t **profiles = NULL; size_t *lengths = NULL, profileCount = 0;
    plist_t *apps = NULL; size_t appCount = 0;
    NSMutableArray *matchingProfiles = [NSMutableArray array], *matchingApps = [NSMutableArray array];
    NSMutableSet *permittedIDs = [NSMutableSet set];
    NSString *prefix = [team stringByAppendingString:@"."];
    NSString *deviceID = nil;
    BOOL ok = NO, profilesComplete = YES;
    if (!StrataOpenTunnel(pairingPath, address, port, &adapter, &handshake, error)) return nil;
    do {
        deviceID = StrataTunnelUDID(adapter, handshake, error);
        if (!deviceID.length) { if (error) *error = StrataRefreshError(@"The paired iPhone did not report its identity."); break; }
        if (StrataIdeviceFailed(installation_proxy_connect_rsd(adapter, handshake, &appsClient), @"Opening the app inventory", error)) break;
        plist_t options = plist_new_dict(), attributes = plist_new_array();
        plist_dict_set_item(options, "ApplicationType", plist_new_string("User"));
        const char *keys[] = {"CFBundleIdentifier", "CFBundleDisplayName", "CFBundleName", "Path",
                              "CFBundleShortVersionString", "CFBundleVersion", "ApplicationType", "Entitlements", "SignerIdentity",
                              "PlugInKitPlugins", "PluginKitPlugins", "AppExtensions", "AppClips", "WatchKitApps", "Extensions"};
        for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) plist_array_append_item(attributes, plist_new_string(keys[i]));
        plist_dict_set_item(options, "ReturnAttributes", attributes);
        struct IdeviceFfiError *browseError = installation_proxy_browse(appsClient, options, &apps, &appCount);
        plist_free(options);
        if (StrataIdeviceFailed(browseError, @"Reading installed apps", error)) break;
        // Confirm the exact local install (including its randomized container), not just a matching bundle ID.
        BOOL sameHost = NO;
        NSURL *ours = NSBundle.mainBundle.bundleURL.URLByResolvingSymlinksInPath;
        for (size_t i = 0; i < appCount; i++) {
            @autoreleasepool {
                NSDictionary *app = StrataAppPlist(apps[i]);
                NSString *identifier = app[@"CFBundleIdentifier"];
                if (![identifier isKindOfClass:NSString.class] || ![identifier isEqual:host]) continue;
                NSDictionary *ents = app[@"Entitlements"];
                sameHost = [ents isKindOfClass:NSDictionary.class] && [ents[@"application-identifier"] isEqual:[prefix stringByAppendingString:host]] &&
                    [StrataInstalledBundleURL(app[@"Path"]).path isEqualToString:ours.path];
            }
            if (sameHost) break;
        }
        if (!sameHost) { if (error) *error = StrataRefreshError(@"The paired device did not confirm this installation of Strata."); break; }
        if (hostIDs) [permittedIDs unionSet:hostIDs];
        for (size_t i = 0; !hostIDs && i < appCount; i++) {
            @autoreleasepool {
                NSDictionary *app = StrataAppPlist(apps[i]);
                NSString *identifier = app[@"CFBundleIdentifier"];
                if (![identifier isKindOfClass:NSString.class] || !identifier.length || [identifier isEqual:host] ||
                    [identifier hasPrefix:[host stringByAppendingString:@"."]] || [identifier.lowercaseString hasPrefix:@"com.apple."] ||
                    (identifiers && ![identifiers containsObject:identifier]) || ![app[@"ApplicationType"] isEqual:@"User"]) continue;
                NSDictionary *ents = app[@"Entitlements"];
                if (![ents isKindOfClass:NSDictionary.class] || ![ents[@"application-identifier"] isEqual:[prefix stringByAppendingString:identifier]]) continue;
                NSString *name = app[@"CFBundleDisplayName"] ?: app[@"CFBundleName"];
                NSString *version = app[@"CFBundleShortVersionString"], *build = app[@"CFBundleVersion"], *signer = app[@"SignerIdentity"];
                NSMutableDictionary *row = [@{@"id":identifier, @"name":[name isKindOfClass:NSString.class] ? name : identifier,
                    @"version":[version isKindOfClass:NSString.class] ? version : @"",
                    @"continuityAllowed":@NO, @"osEntitlements":ents} mutableCopy];
                NSURL *bundle = StrataInstalledBundleURL(app[@"Path"]);
                BOOL unavailable = NO;
                if (bundle && !StrataInventoryHasComponents(app)) {
                    if (StrataStandaloneBundle(bundle, &unavailable)) {
                        NSDictionary *signature = StrataLiveSignature(bundle, identifier, ents, &unavailable);
                        if (signature) { [row addEntriesFromDictionary:signature]; [permittedIDs addObject:[prefix stringByAppendingString:identifier]]; }
                    }
                    // Keep these fields separate from cryptographically verified leaf/entitlements.
                    // No compatibility evidence is produced on malformed data, readable invalid code or nested components.
                    if ((unavailable || row[@"certificate"]) &&
                        [ents[@"com.apple.developer.team-identifier"] isEqual:team] &&
                        [version isKindOfClass:NSString.class] && version.length &&
                        [build isKindOfClass:NSString.class] && build.length &&
                        [signer isKindOfClass:NSString.class] && signer.length) {
                        row[@"bundleInstance"] = bundle.path;
                        row[@"buildVersion"] = build;
                        row[@"signerIdentity"] = signer;
                        row[@"continuityAllowed"] = @(unavailable);
                        [permittedIDs addObject:[prefix stringByAppendingString:identifier]];
                    }
                }
                [matchingApps addObject:row];
            }
        }
        if (permittedIDs.count) {
            if (StrataIdeviceFailed(misagent_connect_rsd(adapter, handshake, &profilesClient), @"Opening the profile service", error)) break;
            if (StrataIdeviceFailed(misagent_copy_all(profilesClient, &profiles, &lengths, &profileCount), @"Reading installed profiles", error)) break;
            for (size_t i = 0; i < profileCount; i++) {
                @autoreleasepool {
                    if (!profiles[i] || !lengths[i] || lengths[i] >= 4000000) { profilesComplete = NO; continue; }
                    NSData *data = [NSData dataWithBytes:profiles[i] length:lengths[i]];
                    NSDictionary *plist = StrataProfilePlist(data);
                    id ents = plist[@"Entitlements"];
                    id appID = [ents isKindOfClass:NSDictionary.class] ? ents[@"application-identifier"] : nil;
                    if (![appID isKindOfClass:NSString.class] || ![appID length]) { profilesComplete = NO; continue; }
                    if (hostIDs ? [permittedIDs containsObject:appID] : StrataProfileRelatedToIDs(appID, permittedIDs)) [matchingProfiles addObject:data];
                }
            }
        }
        ok = YES;
    } while (NO);
    if (apps) idevice_plist_array_free(apps, appCount);
    if (profiles) misagent_free_profiles(profiles, lengths, profileCount);
    if (appsClient) installation_proxy_client_free(appsClient);
    if (profilesClient) misagent_client_free(profilesClient);
    if (handshake) rsd_handshake_free(handshake);
    if (adapter) adapter_free(adapter);
    if (!ok) return nil;
    return hostIDs ? @{@"profiles":matchingProfiles, @"device":deviceID} : @{@"apps":matchingApps, @"profiles":matchingProfiles, @"device":deviceID, @"profilesComplete":@(profilesComplete)};
}

+ (BOOL)installProfiles:(NSArray<NSData *> *)profiles uuids:(NSArray<NSString *> *)uuids pairingFile:(NSString *)pairingPath
                address:(NSString *)address port:(uint16_t)port progress:(void (^)(double, NSString *))progress error:(NSError **)error {
    if (!profiles.count || profiles.count != uuids.count) {
        if (error) *error = StrataRefreshError(@"There are no profiles to install.");
        return NO;
    }
    struct AdapterHandle *adapter = NULL; struct RsdHandshakeHandle *handshake = NULL;
    struct MisagentClientHandle *client = NULL;
    progress(0, @"Connecting through the VPN…");
    if (!StrataOpenTunnel(pairingPath, address, port, &adapter, &handshake, error)) return NO;
    BOOL ok = NO;
    do {
        if (StrataIdeviceFailed(misagent_connect_rsd(adapter, handshake, &client), @"Opening the profile service", error)) break;
        BOOL installed = YES;
        for (NSUInteger i = 0; i < profiles.count; i++) {
            progress(0.2 + 0.6 * i / profiles.count, @"Installing the new profiles…");
            if (StrataIdeviceFailed(misagent_install(client, profiles[i].bytes, profiles[i].length), @"Installing a profile", error)) { installed = NO; break; }
        }
        if (!installed) break;
        progress(0.85, @"Checking the new profiles…");
        NSSet *present = StrataInstalledProfileUUIDs(client, error);
        if (!present) break;
        BOOL found = YES;
        for (NSString *uuid in uuids) if (![present containsObject:uuid.uppercaseString]) found = NO;
        if (!found) {
            if (error) *error = StrataRefreshError(@"iOS accepted the profiles but doesn't list them, so the refresh isn't confirmed.");
            break;
        }
        ok = YES;
    } while (0);
    if (client) misagent_client_free(client);
    if (handshake) rsd_handshake_free(handshake);
    if (adapter) adapter_free(adapter);
    if (ok) progress(1, @"New profiles installed.");
    return ok;
}

+ (NSString *)deviceIdentifierWithPairingFile:(NSString *)pairingPath address:(NSString *)address port:(uint16_t)port error:(NSError **)error {
    struct AdapterHandle *adapter = NULL; struct RsdHandshakeHandle *handshake = NULL;
    struct LockdowndClientHandle *client = NULL;
    if (!StrataOpenTunnel(pairingPath, address, port, &adapter, &handshake, error)) return nil;
    NSString *identifier = nil;
    if (!StrataIdeviceFailed(lockdownd_connect_rsd(adapter, handshake, &client), @"Asking this iPhone for its ID", error)) {
        plist_t value = NULL;
        if (!StrataIdeviceFailed(lockdownd_get_value(client, "UniqueDeviceID", NULL, &value), @"Reading this iPhone's ID", error) && value) {
            char *text = NULL;
            plist_get_string_val(value, &text);
            if (text) { identifier = @(text); plist_mem_free(text); }
            plist_free(value);
        }
        lockdownd_client_free(client);
    }
    if (handshake) rsd_handshake_free(handshake);
    if (adapter) adapter_free(adapter);
    if (!identifier.length && error && !*error) *error = StrataRefreshError(@"This iPhone didn't tell its ID.");
    return identifier.length ? identifier : nil;
}

+ (BOOL)installIPA:(NSURL *)ipa replacingStrata:(BOOL)replacingStrata pairingFile:(NSString *)pairingPath address:(NSString *)address port:(uint16_t)port
          progress:(void (^)(double, NSString *))progress error:(NSError **)error {
    struct AdapterHandle *adapter = NULL; struct RsdHandshakeHandle *handshake = NULL;
    progress(0, @"Connecting through the VPN…");
    if (!StrataOpenTunnel(pairingPath, address, port, &adapter, &handshake, error)) return NO;

    BOOL ok = NO;
    struct AfcClientHandle *afc = NULL;
    struct InstallationProxyClientHandle *installer = NULL;
    do {
        if (StrataIdeviceFailed(afc_client_connect_rsd(adapter, handshake, &afc), @"Opening the file service", error)) break;
        struct IdeviceFfiError *mkdirError = afc_make_directory(afc, "/PublicStaging");
        if (mkdirError) idevice_error_free(mkdirError);   // already exists
        NSString *remote = replacingStrata ? @"/PublicStaging/Strata-refresh.ipa" : @"/PublicStaging/Strata-app.ipa";
        struct AfcFileHandle *file = NULL;
        if (StrataIdeviceFailed(afc_file_open(afc, remote.UTF8String, AfcWrOnly, &file), @"Creating the upload", error)) break;
        NSFileHandle *reader = [NSFileHandle fileHandleForReadingFromURL:ipa error:error];
        unsigned long long total = [[NSFileManager.defaultManager attributesOfItemAtPath:ipa.path error:nil] fileSize], sent = 0;
        BOOL uploaded = reader != nil;
        while (uploaded) @autoreleasepool {
            NSData *chunk = [reader readDataUpToLength:1 << 20 error:error];
            if (!chunk) { uploaded = NO; break; }
            if (chunk.length == 0) break;
            if (StrataIdeviceFailed(afc_file_write(file, chunk.bytes, chunk.length), @"Uploading", error)) { uploaded = NO; break; }
            sent += chunk.length;
            progress(total ? 0.5 * sent / total : 0, replacingStrata ? @"Uploading the signed Strata…" : @"Uploading the app…");
        }
        [reader closeFile];
        struct IdeviceFfiError *closeError = afc_file_close(file);
        if (closeError) idevice_error_free(closeError);
        if (!uploaded) break;
        if (StrataIdeviceFailed(installation_proxy_connect_rsd(adapter, handshake, &installer), @"Opening the installer", error)) break;
        progress(0.5, @"Installing…");
        void (^step)(double) = ^(double fraction) { progress(0.5 + fraction / 2, @"Installing…"); };
        struct IdeviceFfiError *failure = replacingStrata ? installation_proxy_upgrade_with_callback(installer, remote.UTF8String, NULL, StrataInstallProgress, (__bridge void *)step)
                                                          : installation_proxy_install_with_callback(installer, remote.UTF8String, NULL, StrataInstallProgress, (__bridge void *)step);
        // The uploaded copy would otherwise keep taking space.
        struct IdeviceFfiError *cleanup = replacingStrata ? NULL : afc_remove_path(afc, remote.UTF8String);
        if (cleanup) idevice_error_free(cleanup);
        if (StrataIdeviceFailed(failure, @"Installing", error)) break;
        ok = YES;
    } while (0);
    if (installer) installation_proxy_client_free(installer);
    if (afc) afc_client_free(afc);
    if (handshake) rsd_handshake_free(handshake);
    if (adapter) adapter_free(adapter);
    return ok;
}

@end
