#include <stdbool.h>
#include <sys/stat.h>
#include <string.h>
#include <stdio.h>
#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <Security/Authorization.h>
#import <dispatch/dispatch.h>

extern NSString *RSRouteTest(void);
extern NSString *RSTunnel(NSString *action, NSDictionary *args);
void rs_dispatch_main(void) { dispatch_main(); }

static NSDictionary *Primary(void) {
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("RsXray"), NULL, NULL);
    if (!store) return nil;
    NSDictionary *v4 = CFBridgingRelease(SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/IPv4")));
    NSDictionary *v6 = CFBridgingRelease(SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/IPv6")));
    CFRelease(store);
    if (v4[@"PrimaryService"] && v6[@"PrimaryService"] &&
        ![v4[@"PrimaryService"] isEqual:v6[@"PrimaryService"]]) return nil;
    return v4[@"PrimaryService"] ? v4 : v6;
}

static NSArray *Keys(NSString *scheme) {
    return @[[scheme stringByAppendingString:@"Enable"], [scheme stringByAppendingString:@"Proxy"],
             [scheme stringByAppendingString:@"Port"]];
}
static NSDictionary *Selected(NSDictionary *dict, NSString *scheme) {
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    for (NSString *key in Keys(scheme)) result[key] = dict[key];
    return result;
}
static NSDictionary *Local(NSString *scheme, NSNumber *port) {
    NSArray *keys = Keys(scheme);
    return @{keys[0]:@1, keys[1]:@"127.0.0.1", keys[2]:port};
}
static BOOL Managed(NSDictionary *current) {
    for (NSString *key in @[@"ProxyAutoConfigEnable",@"ProxyAutoDiscoveryEnable",
                            @"HTTPUser",@"HTTPSUser",@"HTTPPassword",@"HTTPSPassword"]) {
        if ([current[key] boolValue] || ([current[key] isKindOfClass:NSString.class] && [current[key] length])) return YES;
    }
    return NO;
}

// Restore each protocol as a group. Never combine a user's new host with
// our old port, or replace fields such as ExceptionsList and SOCKSProxy.
static BOOL RestoreGroups(NSMutableDictionary *current, NSDictionary *before, NSNumber *port) {
    BOOL clean = YES;
    for (NSString *scheme in @[@"HTTP",@"HTTPS"]) {
        NSDictionary *now = Selected(current,scheme);
        if ([now isEqual:Selected(before,scheme)]) continue;
        if (![now isEqual:Local(scheme,port)]) { clean = NO; continue; }
        for (NSString *key in Keys(scheme)) current[key] = before[key];
    }
    return clean;
}

static NSString *SelfTest(void) {
    NSDictionary *old = @{@"HTTPEnable":@0,@"HTTPProxy":@"old",@"ExceptionsList":@[@"local"]};
    NSMutableDictionary *now = [old mutableCopy];
    for (NSString *s in @[@"HTTP",@"HTTPS"]) [now addEntriesFromDictionary:Local(s,@8080)];
    now[@"HTTPPort"] = @9090;
    if (RestoreGroups(now,old,@8080) || now[@"HTTPSProxy"] || ![now[@"HTTPPort"] isEqual:@9090])
        return @"Conflict handling failed";
    now[@"HTTPPort"] = @8080;
    if (!RestoreGroups(now,old,@8080) || ![now isEqual:old] || !RestoreGroups(now,old,@8080))
        return @"Restoration failed";
    if (!Managed(@{@"ProxyAutoConfigEnable":@1}) || Managed(old)) return @"PAC detection failed";
    return nil;
}

static NSString *Apply(SCPreferencesRef prefs, SCNetworkServiceRef service, NSDictionary *args,
                       BOOL enable, NSDictionary *journal, NSString *sid) {
    NSString *path = args[@"file"];
    SCNetworkProtocolRef proto = SCNetworkServiceCopyProtocol(service,kSCNetworkProtocolTypeProxies);
    if (!proto) return @"Network service has no proxy configuration";
    id held __attribute__((objc_precise_lifetime)) = CFBridgingRelease(proto);
    (void)held;
    NSDictionary *raw = (__bridge NSDictionary *)SCNetworkProtocolGetConfiguration(proto) ?: @{};
    NSMutableDictionary *next = [raw mutableCopy];
    BOOL clean = YES;
    if (enable) {
        if ([NSFileManager.defaultManager fileExistsAtPath:path]) return @"Resolve the previous proxy recovery journal first";
        if (!SCNetworkProtocolGetEnabled(proto) || Managed(raw) ||
            [raw[@"HTTPEnable"] boolValue] || [raw[@"HTTPSEnable"] boolValue])
            return @"Existing proxy, PAC or disabled proxy service. Use local mode.";
        if (![Primary()[@"PrimaryService"] isEqual:sid]) return @"Network changed before proxy activation";
        NSMutableDictionary *before = [NSMutableDictionary dictionary];
        for (NSString *scheme in @[@"HTTP",@"HTTPS"]) {
            [before addEntriesFromDictionary:Selected(raw,scheme)];
            [next addEntriesFromDictionary:Local(scheme,args[@"port"])];
        }
        NSDictionary *record = @{@"service":sid,@"before":before,@"port":args[@"port"],
            @"name":(__bridge NSString *)SCNetworkServiceGetName(service) ?: sid};
        NSError *error = nil;
        NSData *bytes = [NSPropertyListSerialization dataWithPropertyList:record
            format:NSPropertyListBinaryFormat_v1_0 options:0 error:&error];
        if (!bytes || ![bytes writeToFile:path options:NSDataWritingAtomic error:&error])
            return error.localizedDescription ?: @"Cannot create proxy recovery journal";
        if (chmod(path.fileSystemRepresentation,0600)!=0) return @"Cannot restrict proxy journal permissions";
        NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
        if (!handle || ![handle synchronizeAndReturnError:&error])
            return error.localizedDescription ?: @"Cannot sync recovery journal";
        [handle closeFile];
    } else {
        clean = RestoreGroups(next,journal[@"before"],journal[@"port"]);
    }
    if (![raw isEqual:next] && (!SCNetworkProtocolSetConfiguration(proto,(__bridge CFDictionaryRef)next)
                              || !SCPreferencesCommitChanges(prefs)))
        return @"Cannot commit proxy settings. Check network permissions.";
    if (!SCPreferencesApplyChanges(prefs)) return @"Cannot apply proxy settings. Retry recovery.";
    // Read via a new preferences session, not the in-memory dictionary we wrote.
    SCPreferencesRef fresh = SCPreferencesCreate(NULL,CFSTR("RsXray verify"),NULL);
    SCNetworkServiceRef live = fresh ? SCNetworkServiceCopy(fresh,(__bridge CFStringRef)sid) : NULL;
    SCNetworkProtocolRef check = live ? SCNetworkServiceCopyProtocol(live,kSCNetworkProtocolTypeProxies) : NULL;
    NSDictionary *actual = check ? (__bridge NSDictionary *)SCNetworkProtocolGetConfiguration(check) : nil;
    BOOL valid = check != NULL;
    for (NSString *scheme in @[@"HTTP",@"HTTPS"])
        valid &= [Selected(actual,scheme) isEqual:Selected(next,scheme)];
    if (check) CFRelease(check);
    if (live) CFRelease(live);
    if (fresh) CFRelease(fresh);
    if (!valid) return @"Proxy settings did not persist";
    if (enable) {
        // configd publishes changes asynchronously. Do not report a working
        // proxy until the effective system configuration agrees.
        for (int retry = 0; retry < 40; retry++) {
            NSDictionary *active = CFBridgingRelease(SCDynamicStoreCopyProxies(NULL));
            if (![Primary()[@"PrimaryService"] isEqual:sid]) return @"Network changed during activation";
            if ([Selected(active,@"HTTP") isEqual:Local(@"HTTP",args[@"port"])] &&
                [Selected(active,@"HTTPS") isEqual:Local(@"HTTPS",args[@"port"])] && !Managed(active))
                return nil;
            [NSThread sleepForTimeInterval:0.05];
        }
        return @"System proxy settings did not take effect";
    }
    if (!clean) return [NSString stringWithFormat:@"Proxy settings for %@ changed externally. Review Network > Proxies and retry recovery.",journal[@"name"]];
    if (!enable) {
        NSError *error = nil;
        if (![NSFileManager.defaultManager removeItemAtPath:path error:&error]) return error.localizedDescription;
    }
    return nil;
}

static NSString *Proxy(NSString *action, NSDictionary *args, NSString **output) {
    BOOL enable = [action isEqual:@"enable"], restore = [action isEqual:@"restore"];
    BOOL write = enable || restore;
    NSDictionary *primary = Primary();
    NSDictionary *record = nil;
    if (restore || [action isEqual:@"check"]) {
        record = [NSDictionary dictionaryWithContentsOfFile:args[@"file"]];
        if (![record[@"service"] isKindOfClass:NSString.class] ||
            ![record[@"before"] isKindOfClass:NSDictionary.class] ||
            ![record[@"port"] isKindOfClass:NSNumber.class]) return @"Invalid proxy recovery journal";
    }
    NSString *sid = record[@"service"] ?: primary[@"PrimaryService"];
    if (!sid || (!restore && ![sid isEqual:primary[@"PrimaryService"]]))
        return @"No single active Wi-Fi/Ethernet service or network changed";
    AuthorizationRef auth = NULL;
    if (write && AuthorizationCreate(NULL,kAuthorizationEmptyEnvironment,kAuthorizationFlagDefaults,&auth) != errAuthorizationSuccess)
        return @"Network authorization unavailable";
    SCPreferencesRef prefs = write ? SCPreferencesCreateWithAuthorization(NULL,CFSTR("RsXray"),NULL,auth)
                                   : SCPreferencesCreate(NULL,CFSTR("RsXray"),NULL);
    BOOL locked = write && prefs && SCPreferencesLock(prefs,false);
    SCNetworkServiceRef service = prefs ? SCNetworkServiceCopy(prefs,(__bridge CFStringRef)sid) : NULL;
    SCNetworkInterfaceRef iface = service ? SCNetworkServiceGetInterface(service) : NULL;
    NSString *type = iface ? (__bridge NSString *)SCNetworkInterfaceGetInterfaceType(iface) : nil;
    NSString *error = nil;
    if (write && !locked) error = @"Network settings locked or authorization declined";
    else if (!service) error = @"Network service unavailable. Reconnect and retry recovery.";
    else if (!restore && !([type isEqual:(__bridge NSString *)kSCNetworkInterfaceTypeIEEE80211] ||
                           [type isEqual:(__bridge NSString *)kSCNetworkInterfaceTypeEthernet]))
        error = @"Select a Wi-Fi or Ethernet connection";
    else if (write) error = Apply(prefs,service,args,enable,record,sid);
    else if ([action isEqual:@"check"]) {
        NSDictionary *active = CFBridgingRelease(SCDynamicStoreCopyProxies(NULL));
        for (NSString *scheme in @[@"HTTP",@"HTTPS"])
            if (![Selected(active,scheme) isEqual:Local(scheme,record[@"port"])] || Managed(active))
                error = @"Active proxy settings changed";
    } else {
        *output = [action isEqual:@"name"] ? (__bridge NSString *)SCNetworkServiceGetName(service)
                                           : primary[@"PrimaryInterface"];
        if (!*output) error = @"Missing network interface";
    }
    if (service) CFRelease(service);
    if (locked) SCPreferencesUnlock(prefs);
    if (prefs) CFRelease(prefs);
    if (auth) AuthorizationFree(auth,kAuthorizationFlagDefaults);
    return error;
}

bool rs_network(const char *command, const char *input, char *result, size_t capacity) {
    @autoreleasepool {
        NSString *action = [NSString stringWithUTF8String:command];
        NSDictionary *args = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:input length:strlen(input)]
            options:0 error:NULL];
        NSString *answer = @"";
        NSString *error;
        if ([action isEqual:@"selftest"]) error = SelfTest() ?: RSRouteTest();
        else if ([@[@"start",@"stop",@"heartbeat"] containsObject:action]) error = RSTunnel(action,args);
        else error = Proxy(action,args,&answer);
        snprintf(result,capacity,"%s",(error ?: answer ?: @"").UTF8String);
        return error == nil;
    }
}
